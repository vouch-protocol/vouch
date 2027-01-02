"""The owner reads a freeze, and lifts it, only on the vitals service's signed word.

``VitalsJobStore.frozen`` reads whether an agent's job passes are frozen, and
``unfreeze`` sends the owner's word that lifts the freeze. The vitals service
signs both answers as it signs every other answer to the owner: for that one
request, with both signatures. A stub service here answers the way something
between the owner and the vitals service could: with no signature, with the
Ed25519 signature alone, under another ML-DSA key, or with what it says
changed. None of these is ever taken as the real answer.
"""

from __future__ import annotations

import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Iterator, Optional, Tuple

import pytest

from vouch import AgentIdentity
from vouch.job._rules import now_text, rule, signer_members
from vouch.job.vitals import NotConfirmed, VitalsJobStore

pytestmark = pytest.mark.post_quantum_default

STORE = "st_freezetest"
DIGEST = "sha256:" + "ab" * 32


class Stub:
    """A vitals service that answers the freeze read and the unfreeze, signed
    as ``mode`` says: ``signed`` (both signatures), ``unsigned`` (the bare
    words), ``one`` (Ed25519 alone), ``changed`` (signed, then changed),
    ``old`` (the bare words of a 5.1.1 service), ``replay`` (the last signed
    freeze answer again), ``other_did`` (signed for a read of another agent),
    ``error`` (a refusal) and ``not_signed`` (a change made whose answer
    could not be signed)."""

    def __init__(self) -> None:
        self.vitals = AgentIdentity(persist=False)
        self.frozen = True
        self.read_mode = "signed"
        self.lift_mode = "signed"
        self.other = AgentIdentity(persist=False).did
        self.last_freeze: Dict[str, Any] = {}
        stub = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return None

            def do_GET(self) -> None:  # noqa: N802 - the stdlib's name
                parts = urllib.parse.urlsplit(self.path)
                did = urllib.parse.unquote(parts.path[len("/job-freezes/") :])
                nonce = urllib.parse.parse_qs(parts.query).get("nonce", [""])[0]
                mode = stub.read_mode
                if mode == "other_did":
                    did, mode = stub.other, "signed"
                said: Dict[str, Any] = {"did": did, "frozen": stub.frozen}
                if stub.frozen:
                    said.update(proofKind="two_sessions_follow_one", proofDigest=DIGEST)
                flip = ("frozen", not stub.frozen)
                self._answer(stub.reply("freeze", {"did": did, "nonce": nonce}, said, mode, flip))

            def do_POST(self) -> None:  # noqa: N802 - the stdlib's name
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                said = {"answer": "unfrozen", "lifted": True}
                reply = stub.reply("unfreeze", body, said, stub.lift_mode, ("lifted", False))
                if stub.lift_mode == "signed":
                    stub.frozen = False
                self._answer(reply)

            def _answer(self, answered: Tuple[int, Dict[str, Any]]) -> None:
                status, reply = answered
                raw = json.dumps(reply).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def reply(
        self, kind: str, request: Dict[str, Any], said: Dict[str, Any], mode: str, flip: Any
    ) -> Tuple[int, Dict[str, Any]]:
        if mode == "unsigned":
            return 200, {"ok": True, **said}
        if mode == "old":
            return 200, dict(said)
        if mode == "error":
            return 503, {"ok": False, "reasons": ["x"]}
        if mode == "not_signed":
            return 503, {"ok": False, "reasons": ["answer_not_signed"]}
        if mode == "replay":
            return 200, self.last_freeze
        signer = self.vitals._signer
        keys: Dict[str, Any] = {"seed": signer._raw_priv.private_bytes_raw().hex()}
        keys.update({"postQuantum": False} if mode == "one" else signer_members(signer))
        answer = rule(
            "job.countAnswer",
            vitals=self.vitals.did,
            **keys,
            kind=kind,
            request=request,
            store=STORE,
            said=said,
            now=now_text(),
        )["answer"]
        if mode == "changed":
            name, value = flip
            answer["credentialSubject"][name] = value
        if kind == "freeze":
            self.last_freeze = {"ok": True, "answer": answer}
        return 200, {"ok": True, "answer": answer}

    def store(self, mldsa_key: Optional[str] = None, **settings: Any) -> VitalsJobStore:
        key = mldsa_key or self.vitals.signer.public_key_mldsa_multikey()
        return VitalsJobStore(
            self.url, vitals=self.vitals.did, store_id=STORE, mldsa_key=key, **settings
        )


@pytest.fixture()
def stub() -> Iterator[Stub]:
    made = Stub()
    thread = threading.Thread(target=made.server.serve_forever, daemon=True)
    thread.start()
    try:
        yield made
    finally:
        made.server.shutdown()
        made.server.server_close()


def _agent() -> str:
    return AgentIdentity(persist=False).did


def _other_key() -> str:
    return AgentIdentity(persist=False).signer.public_key_mldsa_multikey()


def test_a_signed_freeze_read_and_unfreeze_are_taken(stub: Stub) -> None:
    did, owner = _agent(), AgentIdentity(persist=False)
    store = stub.store()
    assert store.frozen(did) == {
        "did": did,
        "frozen": True,
        "kind": "two_sessions_follow_one",
        "proofDigest": DIGEST,
    }
    assert store.unfreeze(owner, {"id": "urn:uuid:card"}, did) is True
    assert store.frozen(did) == {"did": did, "frozen": False}


@pytest.mark.parametrize("mode", ["unsigned", "one", "changed"])
def test_a_freeze_read_that_does_not_check_out_is_no_answer(stub: Stub, mode: str) -> None:
    stub.read_mode = mode
    with pytest.raises(NotConfirmed, match="does not check out"):
        stub.store().frozen(_agent())


def test_a_freeze_read_under_another_ml_dsa_key_is_no_answer(stub: Stub) -> None:
    with pytest.raises(NotConfirmed, match="does not check out"):
        stub.store(mldsa_key=_other_key()).frozen(_agent())


def test_a_freeze_read_with_one_signature_counts_only_with_the_opt_out(stub: Stub) -> None:
    stub.read_mode = "one"
    did = _agent()
    assert stub.store(require_post_quantum=False).frozen(did)["frozen"] is True
    # With the opt-out too, a changed answer is no answer.
    stub.read_mode = "changed"
    with pytest.raises(NotConfirmed):
        stub.store(require_post_quantum=False).frozen(did)


def test_an_unsigned_freeze_read_sends_no_unfreeze(stub: Stub) -> None:
    stub.read_mode = "unsigned"
    with pytest.raises(ValueError, match="so no unfreeze was sent") as refused:
        stub.store().unfreeze(AgentIdentity(persist=False), {"id": "urn:uuid:card"}, _agent())
    assert not isinstance(refused.value, NotConfirmed)
    assert stub.frozen is True


@pytest.mark.parametrize("mode", ["unsigned", "one", "changed"])
def test_an_unfreeze_answer_that_does_not_check_out_is_not_confirmed(stub: Stub, mode: str) -> None:
    stub.lift_mode = mode
    with pytest.raises(NotConfirmed):
        stub.store().unfreeze(AgentIdentity(persist=False), {"id": "urn:uuid:card"}, _agent())


def test_an_unfreeze_answer_under_another_ml_dsa_key_is_not_confirmed(stub: Stub) -> None:
    # The store holds another key: even the first read does not check out,
    # so no unfreeze is sent.
    store = stub.store(mldsa_key=_other_key())
    with pytest.raises(ValueError, match="so no unfreeze was sent"):
        store.unfreeze(AgentIdentity(persist=False), {"id": "urn:uuid:card"}, _agent())
    assert stub.frozen is True


def test_an_unfreeze_answer_signed_for_another_word_is_not_confirmed(
    stub: Stub, monkeypatch: Any
) -> None:
    # A signed answer of the right kind, but to another body: it names another
    # request, so it is no answer to this one.
    real = stub.reply

    def for_another(kind: str, request: Dict[str, Any], *rest: Any) -> Tuple[int, Dict[str, Any]]:
        if kind == "unfreeze":
            request = {**request, "word": {"id": "urn:uuid:another-word"}}
        return real(kind, request, *rest)

    monkeypatch.setattr(stub, "reply", for_another)
    with pytest.raises(NotConfirmed):
        stub.store().unfreeze(AgentIdentity(persist=False), {"id": "urn:uuid:card"}, _agent())


def test_an_older_service_is_told_to_update(stub: Stub) -> None:
    stub.read_mode = "old"
    with pytest.raises(ValueError, match="older than this vouch .* update it") as refused:
        stub.store().frozen(_agent())
    assert not isinstance(refused.value, NotConfirmed)


@pytest.mark.parametrize("mode", ["replay", "other_did", "error"])
def test_a_replayed_misdirected_or_refused_freeze_read_gives_no_result(
    stub: Stub, mode: str
) -> None:
    did, store = _agent(), stub.store()
    # A first, good read: the one a replay hands back.
    assert store.frozen(did)["frozen"] is True
    stub.read_mode = mode
    with pytest.raises(ValueError) as refused:
        store.frozen(did)
    if mode != "error":
        assert isinstance(refused.value, NotConfirmed)


def test_a_change_whose_answer_was_not_signed_may_have_been_made(stub: Stub) -> None:
    stub.lift_mode = "not_signed"
    with pytest.raises(NotConfirmed, match="did not sign its answer, so the change may have"):
        stub.store().unfreeze(AgentIdentity(persist=False), {"id": "urn:uuid:card"}, _agent())
