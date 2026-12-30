"""An option passed under its old name is refused with the new name, never read."""

import asyncio
import inspect

import pytest

import vouch
from vouch import AgentIdentity, Verifier
from vouch._renamed import renamed
from vouch.autosign import delegate, sign_intent, signed
from vouch.credential import Credential
from vouch.delegation.attenuation import validate_chain
from vouch.identity.fleet import verify_delegated_chain
from vouch.identity.root_of_trust import verify_identity_chain
from vouch.profiles.reasoning.caveats import verify_capability
from vouch.servers.sidecar.client import SidecarClient
from vouch.verifier import verify_delegation_chain

ROOT = ["did:web:a.example"]


def test_trusted_roots_names_trusted_root():
    was = "trusted_roots was renamed: use trusted_root"
    agent = AgentIdentity(persist=False)
    credential = agent.sign(action="read", target="api", resource="files/x")
    for call in (
        lambda: vouch.verify(credential, trusted_roots=ROOT),
        lambda: Verifier(trusted_roots=ROOT),
        lambda: Verifier.verify(credential, trusted_roots=ROOT),
        lambda: Verifier().check_vouch_credential(credential, trusted_roots=ROOT),
        lambda: verify_delegation_chain(credential, trusted_roots=ROOT),
        lambda: verify_delegated_chain([credential], trusted_roots=ROOT),
        lambda: agent.verify(credential, trusted_roots=ROOT),
        lambda: Credential(credential).verify(trusted_roots=ROOT),
        lambda: validate_chain([], trusted_roots=ROOT),
        lambda: verify_capability([], lambda did: None, {}, trusted_roots=ROOT),
    ):
        with pytest.raises(TypeError, match=was):
            call()


def test_trusted_roots_names_pinned_keys_in_the_identity_chain_check():
    with pytest.raises(TypeError, match="trusted_roots was renamed: use pinned_keys"):
        verify_identity_chain({}, {}, trusted_roots={})


def test_parent_names_parent_credential():
    was = "parent was renamed: use parent_credential"
    agent = AgentIdentity(persist=False)
    grant = agent.sign(action="read", target="api", resource="files/x")
    with pytest.raises(TypeError, match=was):
        sign_intent("read", parent=grant)
    with pytest.raises(TypeError, match=was):
        delegate(action="read", parent=grant)
    with pytest.raises(TypeError, match=was):
        signed(lambda: None, parent=grant)
    with pytest.raises(TypeError, match=was):
        agent.sign(action="read", target="api", resource="files/x", parent=grant)


def test_a_framework_wrapper_names_parent_credential():
    pytest.importorskip("vouch.integrations.crewai.tool")
    from vouch.integrations.crewai.tool import sign_tools

    with pytest.raises(TypeError, match="parent was renamed: use parent_credential"):
        sign_tools([lambda: 1], parent={})


def test_the_sidecar_client_names_its_options():
    with pytest.raises(TypeError, match="timeout was renamed: use timeout_seconds"):
        SidecarClient(timeout=5)
    client = SidecarClient()
    with pytest.raises(TypeError, match="hybrid was renamed: use post_quantum"):
        client.sign({"action": "read"}, hybrid=True)


def test_a_wrapped_call_keeps_its_signature_and_its_kind():
    @renamed(old="new")
    def plain(a, new=None):
        return a, new

    @renamed(old="new")
    async def later(a, new=None):
        return a, new

    assert plain(1, new=2) == (1, 2)
    assert list(inspect.signature(plain).parameters) == ["a", "new"]
    assert inspect.iscoroutinefunction(later)
    assert asyncio.run(later(1, new=2)) == (1, 2)
    with pytest.raises(TypeError, match="old was renamed: use new"):
        plain(1, old=2)
    with pytest.raises(TypeError, match="old was renamed: use new"):
        asyncio.run(later(1, old=2))
    assert list(inspect.signature(vouch.verify).parameters)[0] == "credential"
