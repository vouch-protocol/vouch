"""Smoke tests for vouch.integrations.langchain (pip install "vouch-protocol[langchain]")."""

import asyncio

import pytest

from vouch import Signer, Verifier, generate_identity


def _signer():
    kp = generate_identity()
    return Signer(private_key=kp.private_key_jwk, did=kp.did)


def test_package_exports():
    from vouch.integrations import langchain as vouch_langchain

    for name in ("sign_tools", "signed", "autosign", "sign_intent", "current_credential"):
        assert callable(getattr(vouch_langchain, name)), name
    assert vouch_langchain.SignEachCall is not None
    assert vouch_langchain.CREDENTIAL_META_KEY == "com.vouch-protocol/credential"
    from vouch.autosign import SigningRefusedError

    assert vouch_langchain.SigningRefusedError is SigningRefusedError


def test_sync_and_async_tools_are_signed_under_their_names():
    pytest.importorskip("langchain_core")
    from langchain_core.tools import tool

    from vouch.integrations.langchain import sign_tools

    @tool
    def search(query: str) -> str:
        """Search."""
        return "ok"

    @tool
    async def fetch(url: str) -> str:
        """Fetch."""
        return "page"

    signer = _signer()
    seen = []
    search, fetch = sign_tools([search, fetch], signer=signer, on_signed=seen.append)
    assert search.invoke({"query": "q"}) == "ok"
    assert asyncio.run(fetch.ainvoke({"url": "https://example.com"})) == "page"

    assert [c["credentialSubject"]["intent"]["action"] for c in seen] == ["search", "fetch"]
    for cred in seen:
        ok, _ = Verifier.verify(cred, signer.get_public_key_multikey())
        assert ok
        assert cred["proof"]["cryptosuite"] == "eddsa-jcs-2022"
