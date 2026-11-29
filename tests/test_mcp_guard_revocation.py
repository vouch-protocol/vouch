"""MCP guard with revocation checking on: trust first, signed lists, fixed refusals."""

import base64
import copy
import json

import pytest

pytest.importorskip("mcp", reason="MCP SDK not installed")

from vouch import data_integrity, multikey  # noqa: E402
from vouch.keys import generate_identity  # noqa: E402
from vouch.mcp._guard import GuardConfig, ToolGuard, VouchMcpConfigError  # noqa: E402
from vouch.signer import Signer  # noqa: E402
from vouch.status_list import StatusList, build_status_list_credential, build_status_list_entry  # noqa: E402

URL = "https://status.example/list/1"


def _identity():
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    did = "did:key:" + multikey.encode_ed25519_public(raw)
    return did, Signer(private_key=kp.private_key_jwk, did=did)


TRUSTED_DID, TRUSTED = _identity()
ATTACKER_DID, ATTACKER = _identity()


def _rules(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(
        json.dumps(
            {
                "version": 2,
                "rules": [
                    {
                        "did": TRUSTED_DID,
                        "allow": [
                            {"action": "read_file", "target": "files", "resource": "reports/**"}
                        ],
                    }
                ],
                "deny_default": True,
            }
        )
    )
    return str(path)


def _signed_list(signer, issuer, bits=(7,)):
    lst = StatusList(status_list_id=URL)
    for b in bits:
        lst.revoke(b)
    doc = build_status_list_credential(issuer_did=issuer, status_list=lst)
    doc["proof"] = data_integrity.build_proof(
        doc, signer._raw_priv, signer.verification_method_id()
    )
    return doc


class _Host:
    """Stands in for the status list host and records every fetch."""

    def __init__(self, body=None, error=None):
        self.body = body
        self.error = error
        self.fetched = []

    def __call__(self, url):
        self.fetched.append(url)
        if self.error is not None:
            raise self.error
        return copy.deepcopy(self.body)


def _guard(tmp_path, host, check_revocation=True):
    return ToolGuard(
        GuardConfig(
            rules_path=_rules(tmp_path),
            trusted_issuers=frozenset([TRUSTED_DID]),
            target="files",
            check_revocation=check_revocation,
        ),
        status_fetch=host,
    )


def _call(guard, signer, index=7):
    entry = build_status_list_entry(status_list_credential=URL, status_list_index=index)
    cred = signer.sign(
        action="read_file", target="files", resource="reports/q3.txt", credential_status=entry
    )
    return guard.check(
        "read_file",
        {"path": "reports/q3.txt", "credential": json.dumps(cred)},
        resource_fn=lambda a: a["path"],
    )


def test_revoked_in_signed_list_is_refused(tmp_path):
    host = _Host(_signed_list(TRUSTED, TRUSTED_DID))
    refusal = _call(_guard(tmp_path, host), TRUSTED, index=7)
    assert refusal is not None and refusal.reason == "credential revoked"
    assert refusal.detail is None


def test_clear_bit_in_signed_list_is_allowed(tmp_path):
    host = _Host(_signed_list(TRUSTED, TRUSTED_DID))
    assert _call(_guard(tmp_path, host), TRUSTED, index=5) is None
    assert host.fetched == [URL]


def test_unsigned_or_foreign_list_with_clear_bit_is_refused(tmp_path):
    unsigned = _signed_list(TRUSTED, TRUSTED_DID, bits=())
    del unsigned["proof"]
    foreign = _signed_list(ATTACKER, ATTACKER_DID, bits=())
    tampered = _signed_list(TRUSTED, TRUSTED_DID)
    tampered["credentialSubject"]["encodedList"] = StatusList(status_list_id=URL).encode()
    for body in (unsigned, foreign, tampered):
        refusal = _call(_guard(tmp_path, _Host(body)), TRUSTED, index=7)
        assert refusal is not None and refusal.reason == "revocation status unavailable"


def test_untrusted_issuer_is_refused_before_any_fetch(tmp_path):
    host = _Host(_signed_list(ATTACKER, ATTACKER_DID, bits=()))
    refusal = _call(_guard(tmp_path, host), ATTACKER)
    assert refusal is not None and refusal.reason == "untrusted issuer"
    assert host.fetched == []


def test_fetch_errors_are_never_echoed(tmp_path):
    host = _Host(error=RuntimeError("HTTP 403 <html>internal admin console</html>"))
    refusal = _call(_guard(tmp_path, host), TRUSTED)
    assert refusal is not None and refusal.reason == "revocation status unavailable"
    text = json.dumps(refusal.to_dict())
    assert "internal" not in text and "403" not in text


def test_revocation_off_skips_the_fetch(tmp_path):
    host = _Host(error=RuntimeError("must not be called"))
    assert _call(_guard(tmp_path, host, check_revocation=False), TRUSTED) is None
    assert host.fetched == []


def test_untrusted_issuer_detail_is_bounded(tmp_path):
    guard = _guard(tmp_path, _Host())
    cred = TRUSTED.sign(action="read_file", target="files", resource="reports/q3.txt")
    cred["issuer"] = "did:key:" + "z" * 5000 + "\n"
    refusal = guard.check(
        "read_file",
        {"path": "reports/q3.txt", "credential": json.dumps(cred)},
        resource_fn=lambda a: a["path"],
    )
    assert refusal.reason == "untrusted issuer" and refusal.detail is None


def test_chain_roots_default_to_trusted_issuers_and_env_overrides(tmp_path):
    env = {
        "VOUCH_RULES": _rules(tmp_path),
        "VOUCH_TRUSTED_ISSUERS": TRUSTED_DID,
    }
    cfg = GuardConfig.from_env(server_name="files", env=env)
    assert cfg.chain_roots() == [TRUSTED_DID]
    cfg = GuardConfig.from_env(
        server_name="files", env=dict(env, VOUCH_TRUSTED_ROOTS="yourcompany.com, did:web:b.example")
    )
    assert cfg.chain_roots() == ["did:web:b.example", "did:web:yourcompany.com"]
    with pytest.raises(VouchMcpConfigError):
        GuardConfig.from_env(server_name="files", env=dict(env, VOUCH_TRUSTED_ROOTS="not a root!"))


def test_deeply_nested_credentials_are_refused_cleanly(tmp_path):
    guard = _guard(tmp_path, _Host())
    deep_text = "[" * 5000 + "]" * 5000
    refusal = guard.check("read_file", {"path": "reports/q3.txt", "credential": deep_text})
    assert refusal.reason == "no credential"
    deep = cur = {}
    for _ in range(3000):
        cur["a"] = {}
        cur = cur["a"]
    refusal = guard.check("read_file", {"path": "reports/q3.txt", "credential": deep})
    assert refusal.reason == "no credential"


def test_a_wrong_call_does_not_use_up_the_credential(tmp_path):
    guard = _guard(tmp_path, _Host(), check_revocation=False)
    cred = json.dumps(TRUSTED.sign(action="read_file", target="files", resource="reports/q3.txt"))
    wrong = guard.check(
        "read_file", {"path": "reports/q4.txt", "credential": cred}, resource_fn=lambda a: a["path"]
    )
    assert wrong.reason == "credential does not match request"
    ok = guard.check(
        "read_file", {"path": "reports/q3.txt", "credential": cred}, resource_fn=lambda a: a["path"]
    )
    assert ok is None
    again = guard.check(
        "read_file", {"path": "reports/q3.txt", "credential": cred}, resource_fn=lambda a: a["path"]
    )
    assert again is not None and again.reason == "credential already used"


def test_async_tools_verify_off_the_event_loop(tmp_path):
    import asyncio
    import threading

    guard = _guard(tmp_path, _Host(), check_revocation=False)
    seen = {}
    real_check = guard.check

    def spy(*args, **kwargs):
        seen["thread"] = threading.current_thread()
        return real_check(*args, **kwargs)

    guard.check = spy

    async def read_file(path: str) -> str:
        return "read " + path

    wrapped = guard.wrap(read_file, tool_name="read_file", resource_fn=lambda a: a["path"])
    cred = json.dumps(TRUSTED.sign(action="read_file", target="files", resource="reports/q3.txt"))

    async def run():
        loop_thread = threading.current_thread()
        out = await wrapped(path="reports/q3.txt", credential=cred)
        return out, loop_thread

    out, loop_thread = asyncio.run(run())
    assert out == "read reports/q3.txt"
    assert seen["thread"] is not loop_thread


def test_a_call_shield_refuses_does_not_use_up_the_credential(tmp_path):
    guard = _guard(tmp_path, _Host(), check_revocation=False)
    # Rules allow reports/** only: secrets/key is refused by Shield.
    cred = json.dumps(TRUSTED.sign(action="read_file", target="files", resource="secrets/key"))
    refused = guard.check(
        "read_file", {"path": "secrets/key", "credential": cred}, resource_fn=lambda a: a["path"]
    )
    assert refused is not None and refused.reason != "credential already used"
    store = guard._verifier._replay_store
    assert store.stats["active"] == 0
