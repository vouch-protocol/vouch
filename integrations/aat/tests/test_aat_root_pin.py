"""A chain file cannot supply its own trust anchor: the operator's expected root is required."""

from __future__ import annotations

import pytest

tenuo = pytest.importorskip("tenuo")
from tenuo import Pattern, SigningKey, Warrant  # noqa: E402

from integrations.aat import (  # noqa: E402
    AatError,
    AatGate,
    AatUntrustedRoot,
    ChainDocument,
    verify_chain,
    verify_chain_file,
)


def _self_rooted():
    mine = SigningKey.generate()  # nobody delegated anything to this key
    holder = SigningKey.generate()
    root = (
        Warrant.mint_builder()
        .capability("shell_exec", cmd=Pattern("*"))
        .ttl(3600)
        .holder(holder.public_key)
        .mint(mine)
    )
    doc = ChainDocument(
        root_public_key_pem=mine.public_key.to_pem(), warrants_b64=[root.to_base64()]
    )
    return doc, mine, holder


def test_self_anchored_chain_is_refused_against_the_operators_root():
    doc, _, _ = _self_rooted()
    operator_root = SigningKey.generate().public_key
    with pytest.raises(AatUntrustedRoot):
        verify_chain(doc, expected_root=operator_root)


def test_chain_file_is_refused_against_the_operators_root(tmp_path):
    doc, _, holder = _self_rooted()
    path = tmp_path / "chain.json"
    doc.write(path)
    operator_pem = SigningKey.generate().public_key.to_pem()
    with pytest.raises(AatUntrustedRoot):
        verify_chain_file(path, expected_root=operator_pem)


def test_an_expected_root_is_required():
    doc, _, _ = _self_rooted()
    with pytest.raises(TypeError):
        verify_chain(doc)  # type: ignore[call-arg]
    for empty in (None, "", b""):
        with pytest.raises(AatError):
            verify_chain(doc, expected_root=empty)


def test_matching_root_verifies_in_each_accepted_form():
    doc, mine, holder = _self_rooted()
    for form in (mine.public_key, mine.public_key.to_pem(), mine.public_key.to_pem().encode()):
        chain = verify_chain(doc, expected_root=form)
        assert chain.tools == ["shell_exec"]
    assert AatGate(chain, holder_key=holder).check("shell_exec", {"cmd": "ls"}).allowed
