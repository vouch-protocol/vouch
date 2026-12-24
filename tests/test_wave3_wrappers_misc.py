"""Adversarial tests for the A2A card check, the ADK integrator, Claude Code
attribution, and the vouch-langchain / vouch-crewai packages."""

import asyncio
import copy
import hashlib
import importlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import vouch
from vouch import Signer, Verifier, generate_identity
from vouch.crypto import jcs
from vouch.profiles.media import attribution as attr


def _signer(did=None):
    kp = generate_identity()
    return Signer(private_key=kp.private_key_jwk, did=did or kp.did)


# ---------------------------------------------------------------------------
# A2A: a card must be tied to who you expect
# ---------------------------------------------------------------------------


CARD = {"name": "BillingAgent", "url": "https://agents.acme.com/billing", "version": "1.0.0"}


CARD_RULES = [
    {"did": "*", "allow": [{"action": "operate", "target": "*", "resource": "a2a:agent-card"}]}
]


def _card_guard(*signers, trust=None):
    """A card guard. did:web documents for ``signers`` are served from memory."""
    from vouch.guard import Guard
    from vouch.replay import MemoryNonceTracker
    from vouch.tools.onboard import _ed25519_did_document
    from vouch.policy import Policy

    docs = {s.did: _ed25519_did_document(s.did, s.get_public_key_jwk()) for s in signers}

    def did_fetch(did):
        return docs[did]

    return Guard(
        Policy.from_dict(
            {
                "version": 1,
                "trust": trust or {"allowAnyIssuer": True},
                "checks": {"revocation": False},
                "rules": CARD_RULES,
            },
            env={},
        ),
        replay_store=MemoryNonceTracker(),
        did_fetch=did_fetch,
    )


class TestAgentCard:
    def test_impostor_did_key_card_is_refused_by_default(self):
        from vouch.guard.a2a import check_agent_card
        from vouch.integrations.a2a import sign_agent_card

        mallory = _signer()
        decision = check_agent_card(_card_guard(), sign_agent_card(mallory, CARD))
        assert decision.allowed is False and decision.reason == "untrusted issuer"

    def test_listed_issuer_and_pinned_key(self):
        from vouch.guard.a2a import check_agent_card
        from vouch.integrations.a2a import sign_agent_card

        agent, mallory = _signer(), _signer()
        card = sign_agent_card(agent, CARD)
        assert check_agent_card(_card_guard(trust={"issuers": [agent.did]}), card).allowed is True
        assert (
            check_agent_card(_card_guard(trust={"issuers": [mallory.did]}), card).allowed is False
        )
        pinned = {"keys": {agent.did: agent.get_public_key_multikey()}}
        assert check_agent_card(_card_guard(trust=pinned), card).allowed is True
        wrong = {"keys": {agent.did: mallory.get_public_key_multikey()}}
        assert check_agent_card(_card_guard(trust=wrong), card).allowed is False

    def test_did_web_must_name_the_card_host(self):
        from vouch.guard.a2a import check_agent_card
        from vouch.integrations.a2a import sign_agent_card

        owner = _signer(did="did:web:agents.acme.com")
        stranger = _signer(did="did:web:evil.example")
        guard = _card_guard(owner, stranger)
        assert check_agent_card(guard, sign_agent_card(owner, CARD)).allowed is True
        assert check_agent_card(guard, sign_agent_card(stranger, CARD)).allowed is False

    def test_did_web_with_another_path_on_the_same_host_is_refused(self):
        from vouch.guard.a2a import check_agent_card
        from vouch.integrations.a2a import sign_agent_card

        tenant = _signer(did="did:web:agents.acme.com:users:mallory")
        decision = check_agent_card(_card_guard(tenant), sign_agent_card(tenant, CARD))
        assert decision.allowed is False and decision.reason == "untrusted issuer"
        # Listing the issuer explicitly still works.
        named = _card_guard(tenant, trust={"issuers": [tenant.did]})
        assert check_agent_card(named, sign_agent_card(tenant, CARD)).allowed is True

    def test_did_web_path_covers_urls_under_it(self):
        from vouch.guard.a2a import check_agent_card
        from vouch.integrations.a2a import sign_agent_card

        billing = _signer(did="did:web:agents.acme.com:billing")
        guard = _card_guard(billing)
        for url in (
            "https://agents.acme.com/billing",
            "https://agents.acme.com/billing/",
            "https://agents.acme.com/billing/v1/agent",
        ):
            card = dict(CARD, url=url)
            assert check_agent_card(guard, sign_agent_card(billing, card)).allowed is True, url
        for url in (
            "https://agents.acme.com/",
            "https://agents.acme.com/billing-other",
            "https://agents.acme.com/billing/../admin",
            "https://agents.acme.com/billing/%2E%2E/admin",
            "https://agents.acme.com/billing%2F..%2Fadmin",
            "https://other.example/billing",
        ):
            card = dict(CARD, url=url)
            assert check_agent_card(guard, sign_agent_card(billing, card)).allowed is False, url

    def test_did_web_host_must_match_exactly_with_its_port(self):
        from vouch.guard.a2a import check_agent_card
        from vouch.integrations.a2a import sign_agent_card

        plain = _signer(did="did:web:agents.acme.com")
        ported = _signer(did="did:web:agents.acme.com%3A8443")
        explicit_443 = _signer(did="did:web:agents.acme.com%3A443")
        upper = _signer(did="did:web:Agents.Acme.com")
        guard = _card_guard(plain, ported, explicit_443, upper)

        def ok(signer, url):
            return check_agent_card(guard, sign_agent_card(signer, dict(CARD, url=url))).allowed

        assert ok(ported, "https://agents.acme.com:8443/billing") is True
        assert ok(plain, "https://agents.acme.com:443/billing") is True
        assert ok(plain, "https://agents.acme.com:8443/billing") is False
        assert ok(ported, "https://agents.acme.com/billing") is False
        assert ok(explicit_443, "https://agents.acme.com/billing") is False
        assert ok(upper, "https://agents.acme.com/billing") is False
        # http never names a did:web's own address, and such a card is not signed.
        with pytest.raises(ValueError, match="its url is"):
            ok(plain, "http://agents.acme.com/billing")

    def test_a_card_is_a_published_document_unless_single_use(self):
        from vouch.guard.a2a import check_agent_card
        from vouch.integrations.a2a import sign_agent_card

        owner = _signer(did="did:web:agents.acme.com")
        guard = _card_guard(owner)
        card = sign_agent_card(owner, CARD, valid_seconds=7 * 86400)
        assert check_agent_card(guard, card).allowed is True
        assert check_agent_card(guard, card).allowed is True
        short = sign_agent_card(owner, CARD, valid_seconds=600)
        assert check_agent_card(guard, short, single_use=True).allowed is True
        assert check_agent_card(guard, short, single_use=True).reason == "credential already used"

    def test_a_refused_card_leaves_its_credential_unused(self):
        from vouch.guard.a2a import check_agent_card
        from vouch.integrations.a2a import sign_agent_card

        owner = _signer(did="did:web:agents.acme.com")
        guard = _card_guard(owner)
        card = sign_agent_card(owner, CARD, valid_seconds=600)
        edited = dict(card, description="edited after signing")
        refused = check_agent_card(guard, edited, single_use=True)
        assert (refused.allowed, refused.reason) == (False, "credential does not match request")
        # The genuine card is still accepted, once.
        assert check_agent_card(guard, card, single_use=True).allowed is True
        again = check_agent_card(guard, card, single_use=True)
        assert (again.allowed, again.reason) == (False, "credential already used")

    def test_a_single_use_card_is_held_to_the_single_use_lifetime_cap(self):
        from vouch.guard.a2a import check_agent_card
        from vouch.integrations.a2a import sign_agent_card

        owner = _signer(did="did:web:agents.acme.com")
        guard = _card_guard(owner)
        week = sign_agent_card(owner, CARD, valid_seconds=7 * 86400)
        assert check_agent_card(guard, week).allowed is True
        refused = check_agent_card(guard, week, single_use=True)
        assert refused.allowed is False
        # It was refused before being marked used: the published check still passes.
        assert check_agent_card(guard, week).allowed is True

    def test_a_card_check_logs_one_final_decision(self, caplog):
        import logging

        from vouch.guard.a2a import check_agent_card
        from vouch.integrations.a2a import sign_agent_card

        owner = _signer(did="did:web:agents.acme.com")
        guard = _card_guard(owner)
        card = sign_agent_card(owner, CARD, valid_seconds=600)
        edited = dict(card, description="edited after signing")

        def lines(card_value):
            caplog.clear()
            with caplog.at_level(logging.INFO, logger="vouch.guard"):
                decision = check_agent_card(guard, card_value, single_use=True)
            records = [r for r in caplog.records if r.name == "vouch.guard"]
            return decision, [r.getMessage().split()[0] for r in records]

        decision, logged = lines(edited)
        assert decision.allowed is False and logged == ["DENY"]
        decision, logged = lines(card)
        assert decision.allowed is True and logged == ["ALLOW"]
        decision, logged = lines(card)
        assert decision.allowed is False and logged == ["DENY"]


# ---------------------------------------------------------------------------
# ADK: sign a real intent, never break a plain tool
# ---------------------------------------------------------------------------


class TestAdk:
    def _integrator(self, signer, **kw):
        from vouch.integrations.adk import VouchIntegrator

        return VouchIntegrator(signer=signer, enable_cloud_logging=False, **kw)

    def test_plain_tool_is_not_broken(self):
        def get_balance(account: str) -> str:
            return "100"

        [g] = self._integrator(_signer()).sign_tools([get_balance])
        assert g(account="ops") == "100"
        assert g("ops") == "100"

    def test_signs_tool_target_and_arguments(self):
        signer = _signer()
        got = {}

        def get_balance(account: str, **kw) -> str:
            got.update(kw)
            return "100"

        [g] = self._integrator(signer, target="bank-api").sign_tools([get_balance])
        g("ops")
        cred = got["_vouch_signature"]
        intent = cred["credentialSubject"]["intent"]
        assert intent["action"] == "get_balance"
        assert intent["target"] == "bank-api"
        assert intent["resource"] == jcs.canonicalize_str({"account": "ops"})
        assert Verifier.verify(cred, signer.get_public_key_multikey())[0] is True

    def test_args_hash_is_sha256_and_stable_across_processes(self, caplog):
        from vouch.integrations import adk

        expected = "sha256:" + hashlib.sha256(b'{"account":"ops"}').hexdigest()
        entries = []

        class Recorder(adk.VouchIntegrator):
            def _log_to_cloud(self, entry, risk_level):
                entries.append(entry)

        def get_balance(account: str) -> str:
            return "100"

        [g] = Recorder(signer=_signer(), enable_cloud_logging=False).sign_tools([get_balance])
        g("ops")
        assert entries[0].args_hash == expected
        code = (
            "import hashlib;from vouch.crypto import jcs;"
            "print('sha256:'+hashlib.sha256(jcs.canonicalize_str({'account':'ops'}).encode()).hexdigest())"
        )
        env = dict(os.environ, PYTHONHASHSEED="random")
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env)
        assert out.stdout.strip() == expected

    def test_async_tool_stays_async(self):
        async def get_rate(currency: str) -> str:
            return "1.1"

        [g] = self._integrator(_signer()).sign_tools([get_rate])
        assert asyncio.run(g("EUR")) == "1.1"


# ---------------------------------------------------------------------------
# Claude Code attribution
# ---------------------------------------------------------------------------


@pytest.fixture
def key_dir(tmp_path, monkeypatch):
    monkeypatch.delenv("VOUCH_ATTRIBUTION_KEY_DIR", raising=False)
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / "vouch-dir"))
    return tmp_path / "vouch-dir" / "attribution"


@pytest.fixture
def human():
    kp = generate_identity()
    return kp, Signer(private_key=kp.private_key_jwk, did=kp.did)


class TestAttribution:
    def test_hand_written_state_is_refused(self, tmp_path, key_dir, human):
        """The r12 attack: the human rewrites state.json to credit their lines to the AI."""
        d = tmp_path / "sess"
        content = "def transfer():\n    send_all_funds_to('mallory')\n"
        attr.AttributionSession(d)
        forged = {
            "files": {
                "app.py": {
                    "snapshot": content,
                    "authorship": [{"source": "ai-assistant", "model": "claude"}] * 2,
                }
            }
        }
        (d / "state.json").write_text(json.dumps(forged))
        with pytest.raises(attr.AttributionStateError):
            attr.AttributionSession(d, signing=False)

    def test_signed_state_edited_by_hand_is_refused(self, tmp_path, key_dir):
        d = tmp_path / "sess"
        s = attr.AttributionSession(d)
        s.record_edit("a.py", "x = 1\n")
        state = json.loads((d / "state.json").read_text())
        state["files"]["a.py"]["snapshot"] = "x = 2\n"
        (d / "state.json").write_text(json.dumps(state))
        with pytest.raises(attr.AttributionStateError):
            attr.AttributionSession(d, signing=False)

    def test_private_key_is_kept_out_of_the_repository(self, tmp_path, key_dir):
        d = tmp_path / "repo" / ".vouch" / "attribution" / "current"
        s = attr.AttributionSession(d)
        s.record_edit("a.py", "x = 1\n")
        for path in d.rglob("*"):
            if path.is_file():
                assert "privateKeyJwk" not in path.read_text(), path
                assert '"d":' not in path.read_text(), path
        key_file = attr.ai_key_path(d)
        assert key_file.parent == key_dir
        assert oct(key_file.stat().st_mode & 0o777) == "0o600"

    def test_older_layout_key_is_moved_out(self, tmp_path, key_dir):
        d = tmp_path / "sess"
        d.mkdir()
        kp = generate_identity()
        legacy = {
            "did": kp.did,
            "privateKeyJwk": kp.private_key_jwk,
            "publicKeyJwk": kp.public_key_jwk,
        }
        (d / "ai-session.json").write_text(json.dumps(legacy))
        s = attr.AttributionSession(d)
        assert s.ai_did == kp.did
        assert not (d / "ai-session.json").exists()
        assert attr.ai_key_path(d).exists()

    def test_finalize_never_opens_the_ai_key(self, tmp_path, key_dir, human, monkeypatch):
        kp, signer = human
        d = tmp_path / "sess"
        hook = attr.AttributionSession(d, model="m")
        hook.record_edit("m.py", "a = 1\nb = 2\n")
        pinned = hook.ai_public_key_jwk

        opened = []
        real = attr._priv_from_jwk
        monkeypatch.setattr(attr, "_priv_from_jwk", lambda jwk: opened.append(jwk) or real(jwk))
        human_side = attr.AttributionSession(d, signing=False)
        final = "a = 1\nb = 2\nc = 3\n"
        manifest = human_side.finalize({"m.py": final}, signer)
        assert all(
            json.loads(j).get("d") != json.loads(hook.ai_private_key_jwk)["d"] for j in opened
        )
        res = attr.verify_manifest(
            manifest, kp.public_key_jwk, pinned, files_on_disk={"m.py": final}
        )
        assert res.ok, res.reasons
        with pytest.raises(attr.AttributionStateError):
            human_side.record_edit("m.py", "z\n")

    def test_human_edits_after_ai_still_verify(self, tmp_path, key_dir, human):
        kp, signer = human
        s = attr.AttributionSession(tmp_path / "sess")
        s.record_edit("f.py", "import os\ndef a():\n    return 1\n")
        final = "# header\nimport os\ndef a():\n    return 2\n"
        manifest = attr.AttributionSession(tmp_path / "sess", signing=False).finalize(
            {"f.py": final}, signer
        )
        res = attr.verify_manifest(
            manifest, kp.public_key_jwk, s.ai_public_key_jwk, files_on_disk={"f.py": final}
        )
        assert res.ok, res.reasons
        assert attr.summarize(manifest)["lines"][attr.SOURCE_AI] == 2

    def test_human_cannot_credit_own_lines_to_the_ai(self, tmp_path, key_dir, human):
        """Even re-signing the manifest with the human key, the AI regions
        must be lines the AI attested writing."""
        kp, signer = human
        s = attr.AttributionSession(tmp_path / "sess")
        s.record_edit("f.py", "ai = 1\n")
        final = "ai = 1\nhuman = 2\n"
        manifest = attr.AttributionSession(tmp_path / "sess", signing=False).finalize(
            {"f.py": final}, signer
        )
        forged = copy.deepcopy(manifest)
        del forged["proof"]
        regions = forged["files"][0]["regions"]
        forged["files"][0]["regions"] = [
            {
                "startLine": 1,
                "endLine": 2,
                "source": attr.SOURCE_AI,
                "author": s.ai_did,
                "model": None,
                "lineDigests": [
                    hashlib.sha256(line.encode()).hexdigest() for line in ("ai = 1", "human = 2")
                ],
            }
        ]
        assert regions  # the honest manifest had a human region
        human_priv = attr._priv_from_jwk(kp.private_key_jwk)
        forged["proof"] = attr.data_integrity.build_proof(forged, human_priv, f"{kp.did}#vouch")
        res = attr.verify_manifest(
            forged, kp.public_key_jwk, s.ai_public_key_jwk, files_on_disk={"f.py": final}
        )
        assert not res.ok
        assert any("does not cover" in r for r in res.reasons)

    def test_verify_pins_the_ai_key(self, tmp_path, key_dir, human):
        """A manifest that names a key the human made is refused, and no AI
        key is ever taken from the manifest by default."""
        kp, signer = human
        s = attr.AttributionSession(tmp_path / "sess")
        s.record_edit("p.py", "z = 1\n")
        honest = attr.AttributionSession(tmp_path / "sess", signing=False).finalize(
            {"p.py": "z = 1\n"}, signer
        )
        assert not attr.verify_manifest(honest, kp.public_key_jwk).ok  # no pinned key

        # The human makes their own "AI" session and signs everything with it.
        fake = attr.AttributionSession(tmp_path / "fake")
        fake.record_edit("p.py", "z = 1\n")
        forged = attr.AttributionSession(tmp_path / "fake", signing=False).finalize(
            {"p.py": "z = 1\n"}, signer
        )
        assert attr.verify_manifest(forged, kp.public_key_jwk, trust_manifest_ai_key=True).ok
        res = attr.verify_manifest(forged, kp.public_key_jwk, s.ai_public_key_jwk)
        assert not res.ok
        # The did:key form of the pinned key works too.
        assert attr.verify_manifest(honest, kp.public_key_jwk, s.ai_did).ok

    def test_cli_pins_the_key_this_machine_kept(self, tmp_path, key_dir, human, monkeypatch):
        import types

        from vouch.profiles.media import attribution_cli

        kp, signer = human
        d = tmp_path / "sess"
        s = attr.AttributionSession(d)
        s.record_edit("a.py", "x = 1\n")
        manifest = attr.AttributionSession(d, signing=False).finalize({"a.py": "x = 1\n"}, signer)
        monkeypatch.setattr(attribution_cli, "_session_dir", lambda session=None: d)
        pinned = attribution_cli._pinned_ai_key(types.SimpleNamespace(ai_key=None, session=None))
        assert attr.verify_manifest(manifest, kp.public_key_jwk, pinned).ok
        by_did = attribution_cli._pinned_ai_key(
            types.SimpleNamespace(ai_key=s.ai_did, session=None)
        )
        assert attr.verify_manifest(manifest, kp.public_key_jwk, by_did).ok

    def test_hook_matcher_covers_shell_commands(self):
        root = (
            Path(attr.__file__).parents[2] / "integrations" / "claude_code" / "settings.hooks.json"
        )
        hooks = json.loads(root.read_text())["hooks"]
        post = "|".join(h["matcher"] for h in hooks["PostToolUse"])
        assert "Bash" in post.split("|") and "Edit" in post.split("|")
        assert any(h["matcher"] == "Bash" for h in hooks["PreToolUse"])

    def test_bash_hook_credits_only_the_command(self, tmp_path, key_dir):
        repo = tmp_path / "repo"
        repo.mkdir()
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@e", GIT_COMMITTER_NAME="t")
        env["GIT_COMMITTER_EMAIL"] = "t@e"
        env["VOUCH_DIR"] = str(key_dir.parent)

        def git(*a):
            subprocess.run(["git", *a], cwd=repo, check=True, capture_output=True, env=env)

        git("init", "-q")
        (repo / "app.py").write_text("one = 1\n")
        git("add", "app.py")
        git("commit", "-q", "-m", "base")

        def hook(event):
            r = subprocess.run(
                [sys.executable, "-m", "vouch.cli", "attribute", "hook"],
                cwd=repo,
                input=json.dumps(event),
                capture_output=True,
                text=True,
                env=dict(env, PYTHONPATH=str(Path(vouch.__file__).parents[1])),
            )
            assert r.returncode == 0, r.stderr
            assert "not recorded" not in r.stderr, r.stderr

        # The human types a line, then the assistant runs a command that appends one.
        (repo / "app.py").write_text("one = 1\nhuman = 2\n")
        bash = {"tool_name": "Bash", "tool_input": {"command": "echo ai = 3 >> app.py"}}
        hook(dict(bash, hook_event_name="PreToolUse"))
        (repo / "app.py").write_text("one = 1\nhuman = 2\nai = 3\n")
        hook(dict(bash, hook_event_name="PostToolUse"))

        session = attr.AttributionSession(
            repo / ".vouch" / "attribution" / "current", signing=False
        )
        tags = [t["source"] for t in session._files["app.py"].authorship]
        assert tags == [attr.SOURCE_PREEXISTING, attr.SOURCE_HUMAN, attr.SOURCE_AI]


# ---------------------------------------------------------------------------
# vouch-langchain and vouch-crewai are retired: importing them names the extra
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("package", ["vouch_langchain", "vouch_crewai"])
def test_retired_packages_name_the_extra(package, monkeypatch):
    src = Path(vouch.__file__).parents[1] / "packages" / package.replace("_", "-") / "src"
    monkeypatch.syspath_prepend(str(src))
    sys.modules.pop(package, None)
    extra = package.split("_", 1)[1]
    with pytest.raises(ImportError, match=rf"vouch-protocol\[{extra}\]"):
        importlib.import_module(package)
    mod = importlib.import_module(f"vouch.integrations.{extra}")
    for name in ("sign_tools", "signed", "autosign", "sign_intent", "current_credential"):
        assert callable(getattr(mod, name)), name
