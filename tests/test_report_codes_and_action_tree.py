"""
The report (docs/specs/w3c-cg-report.md) against the code: the rejection
codes of Section 9.3.1, what a remote caller is told (Section 12.4), how
actionMerkleRoot is built (Section 11.3), replay protection for a credential
without an id (Sections 5.3 and 12.2), and every internal section reference.

The report and the codes ship together. In a checkout whose verifiers give no
code, test_the_table_is_the_list_every_language_uses fails, and the other
tests check the reasons only.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import pytest
from _guard_kit import allow_all, policy

import vouch
from vouch.accountability.transparency import merkle_tree_hash
from vouch.crypto import data_integrity
from vouch.crypto.merkle import (
    InclusionProof,
    MerkleTree,
    ProofStep,
    compute_action_merkle_root,
    hash_leaf,
    hash_node,
    root_from_leaf_hashes,
    verify_inclusion,
)
from vouch.delegation.attenuation import malformed_dimension, validate_chain
from vouch.delegation.grants import grant_digest
from vouch.exceptions import PolicyError
from vouch.guard import Call, Guard
from vouch.heartbeat.session import HeartbeatSession
from vouch.heartbeat.vitals import HeartbeatVitals
from vouch.identity.fleet import verify_delegated_chain
from vouch.identity.root_of_trust import (
    ACTION_ISSUE_AGENT_IDENTITY,
    build_agent_identity_credential,
    build_recognized_issuer,
    verify_identity_chain,
)
from vouch.replay import MemoryReplayStore
from vouch.status.list import StatusList, build_status_list_entry
from vouch.verifier import replay_identity

REPO = Path(__file__).resolve().parent.parent
REPORT = (REPO / "docs" / "specs" / "w3c-cg-report.md").read_text(encoding="utf-8")
LINES = REPORT.splitlines()

CODES = [
    "link_signature_invalid",
    "delegation_parent_mismatch",
    "subject_issuer_mismatch",
    "delegation_cycle",
    "untrusted_principal",
    "scope_exceeds_parent",
    "outside_validity_window",
    "delegation_revoked",
    "verifier_budget_exceeded",
    "malformed_delegation",
    "delegation_chain_required",
    "nonce_replay",
    "job_outside",
    "job_full",
    "job_ask",
    "job_arguments_mismatch",
    "job_no_card",
    "job_card_misplaced",
    "job_wrong_store",
    "job_store_unavailable",
    "job_stopped",
    "job_already_used",
    "job_pass_missing",
    "job_pass_wrong_vitals",
    "job_pass_stale",
    "job_session_proof_missing",
    "job_session_proof_invalid",
    "job_paused",
    "job_frozen",
]


DIMENSIONS = ("action", "target", "resource", "time", "rate", "policy")
INTENT = {"action": "read", "target": "t", "resource": "https://api.example/x"}


def _signer() -> vouch.Signer:
    k = vouch.generate_identity()
    return vouch.Signer(private_key=k.private_key_jwk, did=k.did)


def _section(heading: str) -> str:
    """The text under one heading, up to the next heading."""
    match = re.search(rf"^#+ {re.escape(heading)}$\n(.*?)(?=^#+ |\Z)", REPORT, re.M | re.S)
    assert match, heading
    return match.group(1)


def _rows(text: str) -> List[List[str]]:
    """The cells of every table row, header and separator rows left out."""
    rows = [
        [cell.strip() for cell in line.strip("|").split("|")]
        for line in text.splitlines()
        if line.startswith("|")
    ]
    return [r for r in rows if r[0].startswith("`") or "`" in r[-1]]


# ---------------------------------------------------------------------------
# Section 9.3.1: the codes
# ---------------------------------------------------------------------------


def _rows_of(heading: str) -> List[List[str]]:
    return [
        [cell.strip() for cell in line.strip("|").split(" | ")]
        for line in _section(heading).splitlines()
        if line.startswith("| ")
    ]


def _table_codes() -> List[str]:
    return [row[0].strip("`") for row in _rows(_section("9.3.1 Rejection Codes"))]


def test_the_table_lists_each_code_once():
    assert _table_codes() == CODES


def _shipped_codes() -> Optional[List[str]]:
    table = REPO / "scripts" / "reference" / "help.json"
    if not table.is_file():
        return None
    codes = json.loads(table.read_text(encoding="utf-8")).get("refusalCodes")
    # The table maps each code to its plain words, in the order of the report.
    return None if codes is None else list(codes)


def test_the_table_is_the_list_every_language_uses():
    codes = _shipped_codes()
    assert codes is not None, (
        "scripts/reference/help.json holds no refusalCodes: the report says every "
        "verifier gives these codes, so it ships only together with them"
    )
    assert _table_codes() == codes


def _check_code(answer: Any, *allowed: Optional[str]) -> None:
    """The code of a refusal is one of ``allowed``."""
    if _shipped_codes() is None:
        return
    kind = type(answer).__name__
    assert hasattr(answer, "code"), (
        f"{kind} has no code, and the report says this refusal is reported with {allowed[0]}"
    )
    assert answer.code in allowed, (kind, answer.reason, answer.code)


def _row(code: str) -> str:
    return next(r for r in _rows(_section("9.3.1 Rejection Codes")) if r[0] == f"`{code}`")[1]


NOW = "2026-04-26T10:00:00Z"
ROOT, A, B = "did:web:root.example", "did:web:a.example", "did:web:b.example"


def _link(issuer: str, subject: str, **over: Any) -> Dict[str, Any]:
    intent = {"action": "read", "target": "t", "resource": "https://api.example/x"}
    intent.update(over.pop("intent", {}))
    link = {
        "issuer": issuer,
        "subject": subject,
        "intent": intent,
        "validFrom": "2026-04-26T09:00:00Z",
        "validUntil": "2026-04-26T11:00:00Z",
        "rate": {"limit": 10, "window": "PT1H"},
        "policy": {"maxSpend": 100},
    }
    link.update(over)
    return link


def _verdict(second: Optional[Dict[str, Any]] = None, **options: Any) -> Dict[str, Any]:
    chain = [_link(ROOT, A), second if second is not None else _link(A, B)]
    options.setdefault("trusted_root", [ROOT])
    options.setdefault("now_iso", NOW)
    return validate_chain(chain, **options)


def test_a_chain_with_no_fault_has_no_code():
    assert _verdict() == {"valid": True}


@pytest.mark.parametrize(
    "dimension,second",
    [
        ("action", _link(A, B, intent={"action": ["read", "write"]})),
        ("target", _link(A, B, intent={"target": "other"})),
        ("resource", _link(A, B, intent={"resource": "https://api.example/xy"})),
        ("time", _link(A, B, validUntil="2026-04-26T12:00:00Z")),
        ("rate", _link(A, B, rate={"limit": 1, "window": "PT1M"})),
        ("policy", _link(A, B, policy={"maxSpend": 101})),
    ],
)
def test_scope_exceeds_parent_names_the_dimension(dimension, second):
    got = _verdict(second)
    assert (got["valid"], got["code"], got["dimension"]) == (
        False,
        "scope_exceeds_parent",
        dimension,
    )
    row = next(r for r in _rows(_section("9.3.1 Rejection Codes")) if "scope_exceeds" in r[0])
    assert f"`{dimension}`" in row[1]


@pytest.mark.parametrize(
    "limit,options",
    [
        ("depth", {"budget": {"maxDepth": 1}}),
        ("cumulative_ttl", {"budget": {"maxCumulativeTtlSeconds": 60}}),
        ("size", {"second": _link(A, B, note="x" * (1024 * 1024))}),
    ],
)
def test_verifier_budget_exceeded_names_the_limit(limit, options):
    got = _verdict(**options)
    assert (got["valid"], got["code"], got["limit"]) == (False, "verifier_budget_exceeded", limit)
    row = next(r for r in _rows(_section("9.3.1 Rejection Codes")) if "budget" in r[0])
    assert f"`{limit}`" in row[1]


@pytest.mark.parametrize(
    "code,options",
    [
        ("subject_issuer_mismatch", {"second": _link("did:web:other.example", B)}),
        ("delegation_cycle", {"second": _link(A, ROOT)}),
        ("untrusted_principal", {"trusted_root": ["did:web:other.example"]}),
        ("untrusted_principal", {"trusted_root": []}),
        ("outside_validity_window", {"now_iso": "2026-04-26T11:00:31Z"}),
        ("outside_validity_window", {"now_iso": "2026-04-26T08:59:29Z"}),
        ("delegation_revoked", {"revoked_indices": [1]}),
        ("malformed_delegation", {"second": {"issuer": A}}),
    ],
)
def test_the_chain_check_answers_with_the_code_of_the_table(code, options):
    got = _verdict(**options)
    assert (got["valid"], got["code"]) == (False, code)
    assert code in CODES


def test_every_refused_case_of_the_attenuation_vector_names_a_code_of_the_table():
    vector = json.loads(
        (REPO / "test-vectors" / "delegation-attenuation" / "vector.json").read_text("utf-8")
    )
    refused = [c["expect"] for c in vector["cases"] if not c["expect"]["valid"]]
    assert refused and {e["code"] for e in refused} <= set(CODES)


def test_a_dimension_that_cannot_be_compared_is_scope_exceeds_parent_in_the_vector():
    vector = json.loads(
        (REPO / "test-vectors" / "delegation-attenuation" / "vector.json").read_text("utf-8")
    )
    seen = set()
    for case in vector["cases"]:
        request = case.get("request")
        links = request.get("chain") if isinstance(request, dict) else None
        well_formed = isinstance(links, list) and all(
            isinstance(link, dict)
            and isinstance(link.get("issuer"), str)
            and isinstance(link.get("subject"), str)
            and isinstance(link.get("intent", {}), dict)
            for link in links
        )
        broken = [d for d in map(malformed_dimension, links) if d] if well_formed else []
        if broken:
            expect = case["expect"]
            assert (expect["code"], expect["dimension"]) == ("scope_exceeds_parent", broken[0]), (
                case["name"]
            )
            seen.add((broken[0], malformed_dimension(links[0]) is not None))
    # Every dimension, on a later link and on the first link too.
    assert seen == {(d, first) for d in DIMENSIONS for first in (True, False)}
    row = _row("scope_exceeds_parent")
    for words in (
        "on the first link too",
        "`null`, has the wrong type or cannot be read",
        "a `resource` that step 6 refuses",
    ):
        assert words in row
    # The row of the shape checks does not claim the same condition.
    assert "wrong type" not in _row("malformed_delegation")


# ---------------------------------------------------------------------------
# Section 9.3.1 on signed chains: which code a broken link or grant gets
# ---------------------------------------------------------------------------


def _set(path: str, value: Any) -> Callable[[Dict[str, Any]], None]:
    def edit(doc: Dict[str, Any]) -> None:
        *parents, last = path.split(".")
        for key in parents:
            doc = doc[key]
        doc[last] = value

    return edit


def _drop(path: str) -> Callable[[Dict[str, Any]], None]:
    def edit(doc: Dict[str, Any]) -> None:
        *parents, last = path.split(".")
        for key in parents:
            doc = doc[key]
        del doc[last]

    return edit


def _whole_proof_value(length: int) -> Callable[[Dict[str, Any]], None]:
    def edit(link: Dict[str, Any]) -> None:
        link["parentProofValue"] = link["parentCredential"]["proof"]["proofValue"][:length]

    return edit


def _resigned(signer: vouch.Signer, credential: Dict[str, Any]) -> Dict[str, Any]:
    out = {k: v for k, v in credential.items() if k != "proof"}
    out["proof"] = data_integrity.build_proof(
        out, signer._raw_priv, signer.verification_method_id()
    )
    return out


def _chained(
    root: vouch.Signer,
    agent: vouch.Signer,
    grant_edit: Optional[Callable[[Dict[str, Any]], None]] = None,
    link_edit: Optional[Callable[[Dict[str, Any]], None]] = None,
    grant: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """A credential of ``agent`` under one grant of ``root``, built by hand
    from the words of Section 9.2, with the edits signed over."""
    if grant is None:
        grant = copy.deepcopy(root.sign(dict(INTENT, delegatee=agent.did)))
        if grant_edit is not None:
            grant_edit(grant)
        grant = _resigned(root, grant)
    link = {
        "issuer": root.did,
        "subject": agent.did,
        "intent": dict(INTENT),
        "validFrom": "2026-01-01T00:00:00Z",
        "validUntil": "2099-01-01T00:00:00Z",
        "parentCredential": copy.deepcopy(grant),
        "parentProofValue": grant["proof"]["proofValue"][:64],
    }
    if link_edit is not None:
        link_edit(link)
    leaf = copy.deepcopy(agent.sign(INTENT))
    if isinstance(grant.get("validUntil"), str) and grant_edit is None:
        leaf["validFrom"], leaf["validUntil"] = grant["validFrom"], grant["validUntil"]
    leaf["credentialSubject"]["delegationChain"] = [link]
    return _resigned(agent, leaf)


def _verified(root: vouch.Signer, agent: vouch.Signer, credential: Dict[str, Any], **options: Any):
    options.setdefault("trusted_root", [root.did])
    options.setdefault("replay_store", False)
    return vouch.verify(credential, agent.get_public_key_jwk(), **options)


GRANT_INTENT = "credentialSubject.intent"
SHAPE = "malformed_delegation"
UNSIGNED = "delegation_link_unsigned"


@pytest.mark.parametrize(
    "edit,reason,code",
    [
        # What the shape checks of Section 9.2 refuse, before the scope check.
        (_set(f"{GRANT_INTENT}.action", 7), SHAPE, SHAPE),
        (_set(f"{GRANT_INTENT}.action", None), SHAPE, SHAPE),
        (_set(f"{GRANT_INTENT}.target", 7), SHAPE, SHAPE),
        (_set(f"{GRANT_INTENT}.resource", ["x"]), SHAPE, SHAPE),
        (_set("validUntil", "not a time"), SHAPE, SHAPE),
        (_set("validUntil", 5), SHAPE, SHAPE),
        (_set("type", "x"), SHAPE, SHAPE),
        (_drop(f"{GRANT_INTENT}.delegatee"), "delegation_no_delegatee", SHAPE),
        # A grant to its own issuer is a fault of its shape when it is embedded.
        (lambda g: _set(f"{GRANT_INTENT}.delegatee", g["issuer"])(g), SHAPE, SHAPE),
        # What they let through, and the scope check refuses.
        (_set(f"{GRANT_INTENT}.rate", "x"), "scope_exceeds_parent:rate", "scope_exceeds_parent"),
        (_set(f"{GRANT_INTENT}.rate", None), "scope_exceeds_parent:rate", "scope_exceeds_parent"),
        (
            _set(f"{GRANT_INTENT}.policy", [1]),
            "scope_exceeds_parent:policy",
            "scope_exceeds_parent",
        ),
        (
            _set(f"{GRANT_INTENT}.target", None),
            "scope_exceeds_parent:target",
            "scope_exceeds_parent",
        ),
        (
            _set(f"{GRANT_INTENT}.resource", "https://api.example/a/../x"),
            "scope_exceeds_parent:resource",
            "scope_exceeds_parent",
        ),
    ],
)
def test_the_code_of_a_malformed_grant_is_the_one_the_report_names(edit, reason, code):
    root, agent = _signer(), _signer()
    got = _verified(root, agent, _chained(root, agent, grant_edit=edit))
    assert (got.valid, got.reason) == (False, reason)
    _check_code(got, code)


@pytest.mark.parametrize("value", ["gone", None, 5])
@pytest.mark.parametrize(
    "field",
    [
        "issuer",
        "subject",
        "intent",
        "validFrom",
        "validUntil",
        "parentCredential",
        "parentProofValue",
    ],
)
def test_the_code_of_a_link_without_a_required_field(field, value):
    root, agent = _signer(), _signer()
    edit = _drop(field) if value == "gone" else _set(field, value)
    got = _verified(root, agent, _chained(root, agent, link_edit=edit))
    unsigned = field == "parentCredential"
    assert (got.valid, got.reason) == (False, UNSIGNED if unsigned else SHAPE)
    _check_code(got, "link_signature_invalid" if unsigned else SHAPE)
    assert "`parentCredential` is missing or is not an object" in _row("link_signature_invalid")
    assert "a required field other than `parentCredential` is missing" in _row(SHAPE)


def test_a_grant_to_its_own_issuer_is_a_cycle_when_it_is_not_embedded():
    root, agent = _signer(), _signer()
    grant = copy.deepcopy(root.sign(dict(INTENT, delegatee=agent.did)))
    _set(f"{GRANT_INTENT}.delegatee", root.did)(grant)
    grant = _resigned(root, grant)
    key = root.get_public_key_jwk()
    alone = vouch.verify(grant, key, as_grant=True, replay_store=False)
    assert (alone.valid, alone.reason) == (False, "delegation_cycle")
    keys = {root.did: root.get_public_key_multikey()}
    fleet = verify_delegated_chain([grant, agent.sign(INTENT)], trusted_root=keys)
    assert (fleet.ok, fleet.reason) == (False, "credential 0: delegation_cycle")
    for got in (alone, fleet):
        _check_code(got, "delegation_cycle")
    assert "names its own issuer is `malformed_delegation` instead" in _row("delegation_cycle")
    assert "names its own issuer as the `delegatee`" in _row(SHAPE)


def test_a_grant_that_does_not_verify_is_link_signature_invalid():
    root, agent = _signer(), _signer()
    assert _verified(root, agent, _chained(root, agent)).valid
    changed = _set("parentCredential.credentialSubject.intent.action", "write")
    unsigned = _drop("parentCredential.proof")
    for edit, reason in ((changed, "delegation_signature_invalid"), (unsigned, UNSIGNED)):
        got = _verified(root, agent, _chained(root, agent, link_edit=edit))
        assert (got.valid, got.reason) == (False, reason)
        _check_code(got, "link_signature_invalid")


@pytest.mark.parametrize("length", [0, 63, 65, 1000])
def test_parent_proof_value_is_the_first_64_characters(length):
    root, agent = _signer(), _signer()
    assert _verified(root, agent, _chained(root, agent, link_edit=_whole_proof_value(64))).valid
    got = _verified(root, agent, _chained(root, agent, link_edit=_whole_proof_value(length)))
    assert (got.valid, got.reason) == (False, "delegation_link_tampered")
    _check_code(got, "delegation_parent_mismatch")
    # The signer writes the value the report describes.
    grant = root.sign(dict(INTENT, delegatee=agent.did))
    signed = agent.sign(INTENT, parent_credential=grant)["credentialSubject"]["delegationChain"][0]
    assert signed["parentProofValue"] == grant["proof"]["proofValue"][:64]
    assert signed["parentProofValue"].startswith("z")


@pytest.mark.parametrize(
    "edit,reason",
    [
        (lambda c: _set(f"{GRANT_INTENT}.delegatee", c["issuer"])(c), "delegation_cycle"),
        (_set("credentialSubject.parentGrantDigest", 5), SHAPE),
        (_set("credentialSubject.delegationChain", None), SHAPE),
        (_set("credentialSubject.delegationChain", {}), SHAPE),
    ],
)
def test_a_credential_on_its_own_with_a_fault_about_delegation_has_a_code(edit, reason):
    agent = _signer()
    cred = copy.deepcopy(agent.sign(INTENT))
    edit(cred)
    got = vouch.verify(_resigned(agent, cred), agent.get_public_key_jwk(), replay_store=False)
    assert (got.valid, got.reason) == (False, reason)
    _check_code(got, reason)


def test_a_credential_on_its_own_with_another_fault_has_no_code():
    agent, other = _signer(), _signer()
    cred = agent.sign(INTENT)
    for got in (
        vouch.verify(dict(cred, id="urn:uuid:x"), agent.get_public_key_jwk(), replay_store=False),
        vouch.verify(cred, other.get_public_key_jwk(), replay_store=False),
    ):
        assert not got.valid
        _check_code(got, None)


@pytest.mark.parametrize("purpose", ["revocation", "suspension", "unavailable"])
def test_only_a_revoked_grant_is_delegation_revoked(purpose):
    root, agent = _signer(), _signer()
    url = "https://root.example/status/1"
    kind = "suspension" if purpose == "suspension" else "revocation"
    listed = StatusList(status_list_id=url, status_purpose=kind)
    index = listed.allocate_index()
    entry = build_status_list_entry(
        status_list_credential=url, status_list_index=index, status_purpose=kind
    )
    grant = root.sign(dict(INTENT, delegatee=agent.did), credential_status=entry)
    cred = agent.sign(INTENT, parent_credential=grant)

    def fetch(_url: str) -> Dict[str, Any]:
        if purpose == "unavailable":
            raise ConnectionError("down")
        return root.sign_status_list(listed)

    if purpose != "unavailable":
        assert _verified(root, agent, cred, status_fetch=fetch).valid
        listed.set_status(index, True)
    got = _verified(root, agent, cred, status_fetch=fetch)
    assert not got.valid
    _check_code(got, "delegation_revoked" if purpose == "revocation" else None)


# ---------------------------------------------------------------------------
# Sections 5.3 and 12.2: a credential without an id is covered too
# ---------------------------------------------------------------------------


def _signed(signer: vouch.Signer, credential_id: Optional[str], intent=None) -> Dict[str, Any]:
    cred = signer.sign(intent or INTENT)
    del cred["proof"]
    cred.pop("id", None)
    if credential_id is not None:
        cred["id"] = credential_id
    cred["proof"] = data_integrity.build_proof(
        cred, signer._raw_priv, signer.verification_method_id()
    )
    return cred


@pytest.mark.parametrize(
    "credential_id", [None, "urn:uuid:550e8400-e29b-41d4-a716-446655440000"], ids=["no id", "id"]
)
def test_a_second_presentation_is_refused_with_or_without_an_id(credential_id):
    signer = _signer()
    cred = _signed(signer, credential_id)
    assert ("id" in cred) is (credential_id is not None)
    store = MemoryReplayStore()

    def present(c):
        return vouch.verify(c, signer.get_public_key_jwk(), replay_store=store)

    assert present(cred).valid
    again = present(copy.deepcopy(cred))
    assert (again.valid, again.reason) == (False, "this credential was already used")
    _check_code(again, "nonce_replay")
    # An id put on afterwards does not make a new credential.
    renamed = dict(cred, id="urn:uuid:00000000-0000-4000-8000-000000000001")
    assert not present(renamed).valid


def test_the_id_is_not_what_a_verifier_remembers():
    signer = _signer()
    store = MemoryReplayStore()
    same_id = "urn:uuid:550e8400-e29b-41d4-a716-446655440000"
    first = _signed(signer, same_id)
    second = _signed(signer, same_id, dict(INTENT, resource="https://api.example/y"))
    for cred in (first, second):
        assert vouch.verify(cred, signer.get_public_key_jwk(), replay_store=store).valid


def test_single_use_ends_at_the_replay_window_and_the_guard_never_goes_past_it():
    signer = _signer()

    def twice(seconds: int) -> List[bool]:
        cred = signer.sign(INTENT, valid_seconds=seconds)
        store = MemoryReplayStore()
        key = signer.get_public_key_jwk()
        return [vouch.verify(cred, key, replay_store=store).valid for _ in range(2)]

    # Section 12.2: 12 hours is remembered, and a longer one is not.
    assert twice(12 * 3600) == [True, False]
    assert twice(12 * 3600 + 1) == [True, True]
    # A guard acts on what it accepts, so its policy cannot go past 12 hours.
    trust = {"issuers": [signer.did]}
    with pytest.raises(PolicyError):
        policy(trust, [allow_all()], credential={"maxLifetime": "43201s"})
    longest = _guard(trust, credential={"maxLifetime": "12h"})
    assert _ask(longest, signer.sign(INTENT, valid_seconds=12 * 3600)).allowed
    refused = _ask(longest, signer.sign(INTENT, valid_seconds=12 * 3600 + 1))
    assert not refused.allowed
    assert refused.detail == "validity window is longer than this server accepts"


def test_an_entry_outlasts_the_replay_window_when_the_credential_starts_a_little_later():
    signer, store = _signer(), MemoryReplayStore()
    window, skew = 12 * 3600, 30
    now = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
    # It starts 25 seconds from now, inside the clock skew, and lasts 12 hours.
    cred = signer.sign(INTENT, valid_seconds=window, valid_from=now + timedelta(seconds=25))
    clock = [now]
    guard = Guard(
        policy(
            {"issuers": [signer.did]},
            [allow_all()],
            target="t",
            checks={"revocation": False},
            credential={"maxLifetime": "12h", "clockSkew": f"{skew}s"},
        ),
        replay_store=store,
        clock=lambda: clock[0],
    )
    assert _ask(guard, cred).allowed
    _, expires_at = replay_identity(cred, skew)
    kept = expires_at - now.timestamp()
    # Kept until validUntil plus the largest skew any verifier may allow
    # (120 s), whatever skew this one uses.
    assert window < kept == window + 25 + 120
    # Past the window it still verifies, so only the entry refuses it.
    clock[0] = now + timedelta(seconds=window + 1)
    key = signer.get_public_key_jwk()
    assert vouch.verify(cred, key, now=clock[0], replay_store=False).valid
    assert _ask(guard, cred).reason == "credential already used"
    rows = _section("12.2 Tampering")
    assert "An entry MUST be kept until `validUntil` plus the largest clock skew" in rows


def test_an_action_credential_shown_twice_with_its_identity_is_nonce_replay():
    root, issuer, agent = _signer(), _signer(), _signer()
    recognition = build_recognized_issuer(
        root, issuer_did=issuer.did, recognized_actions=[ACTION_ISSUE_AGENT_IDENTITY]
    )
    identity = build_agent_identity_credential(
        issuer, subject_did=agent.did, attributes={"owner": "Acme"}
    )
    action, store = agent.sign(INTENT), MemoryReplayStore()

    def present():
        return verify_identity_chain(
            identity,
            recognition,
            trusted_root=root.did,
            action_credential=action,
            replay_store=store,
        )

    first, again = present(), present()
    assert first.ok, first.reason
    assert (again.ok, again.reason) == (False, "this credential was already used")
    _check_code(again, "nonce_replay")


def test_the_chain_checks_leave_a_long_last_credential_to_the_relying_party():
    # Section 12.2: the fleet and identity chain checks accept a last credential
    # that lasts longer than the replay window each time it is shown.
    root, issuer, agent = _signer(), _signer(), _signer()
    two_days = 2 * 86400
    grant = root.sign(dict(INTENT, delegatee=agent.did), valid_seconds=3 * 86400)
    fleet = [grant, agent.sign(INTENT, valid_seconds=two_days)]
    keys = {root.did: root.get_public_key_multikey()}
    store = MemoryReplayStore()
    twice = [verify_delegated_chain(fleet, trusted_root=keys, replay_store=store) for _ in "ab"]
    assert [r.ok for r in twice] == [True, True]
    recognition = build_recognized_issuer(
        root, issuer_did=issuer.did, recognized_actions=[ACTION_ISSUE_AGENT_IDENTITY]
    )
    identity = build_agent_identity_credential(
        issuer, subject_did=agent.did, attributes={"owner": "Acme"}
    )
    action, store = agent.sign(INTENT, valid_seconds=two_days), MemoryReplayStore()
    shown = [
        verify_identity_chain(
            identity,
            recognition,
            trusted_root=root.did,
            action_credential=action,
            replay_store=store,
        ).ok
        for _ in "ab"
    ]
    assert shown == [True, True]
    assert (
        "The reference fleet chain and identity chain checks (Sections 9.2.1 and 18.2) do not."
        in (_section("12.2 Tampering"))
    )


def test_a_python_fleet_chain_has_no_size_budget_as_the_report_says():
    # Sections 9.4 and 12.5: the Python fleet check applies no size budget.
    root, agent = _signer(), _signer()
    grant = dict(INTENT, delegatee=agent.did, note="x" * (1024 * 1024 + 100))
    # The grant lasts longer than the action under it, so a second ticking over
    # between the two signatures cannot put the action outside the grant.
    fleet = [root.sign(grant, valid_seconds=3600), agent.sign(INTENT)]
    keys = {root.did: root.get_public_key_multikey()}
    assert verify_delegated_chain(fleet, trusted_root=keys, replay_store=False).ok
    dos = _section("12.5 Denial of Service")
    assert "The Python and TypeScript fleet checks have no size or depth budget" in dos


# ---------------------------------------------------------------------------
# Sections 9.3.1 and 12.4: what a guard tells a caller, and what stays here
# ---------------------------------------------------------------------------


def _guard(trust: Dict[str, Any], **sections: Any) -> Guard:
    registry = sections.pop("registry", None)
    sections.setdefault("checks", {"revocation": False})
    return Guard(
        policy(trust, [allow_all()], target="t", **sections),
        replay_store=MemoryReplayStore(),
        revocation_registry=registry,
    )


def _ask(guard: Guard, credential: Dict[str, Any]) -> Any:
    return guard.check(json.dumps(credential), Call("read", INTENT["resource"]))


def _sent(decision: Any) -> Dict[str, Any]:
    return decision.refusal("read")


def test_a_caller_with_no_trusted_key_is_told_what_section_12_4_says():
    root, agent, stranger = _signer(), _signer(), _signer()
    guard = _guard({"roots": [root.did], "acceptDelegates": True})

    def guess(did: str) -> Dict[str, Any]:
        # A grant nobody signed: the stranger only writes a DID in it.
        grant = stranger.sign(dict(INTENT, delegatee=agent.did))
        grant["issuer"] = grant["credentialSubject"]["id"] = did
        link_edit = _set("issuer", did)
        return _sent(_ask(guard, _chained(stranger, agent, grant=grant, link_edit=link_edit)))

    right, wrong = guess(root.did), guess(stranger.did)
    assert right["detail"] == "signature, issuer binding, or validity window failed"
    assert wrong["detail"] == "delegation chain is not trusted"
    # The code goes with an answer only when the answer already says as much.
    assert "code" not in right
    if _shipped_codes() is not None:
        assert wrong["code"] == "untrusted_principal"

    pinned = _guard({"issuers": [agent.did]})
    claimed = dict(stranger.sign(INTENT, valid_seconds=3601), issuer=agent.did)
    assert _ask(pinned, stranger.sign(INTENT)).reason == "untrusted issuer"
    assert _sent(_ask(pinned, claimed))["detail"] == (
        "validity window is longer than this server accepts"
    )
    row = next(r for r in _rows_of("12.4 Information Disclosure") if "trial credentials" in r[0])
    for told in (
        "an issuer is not accepted",
        "a chain does not start at a trusted root",
        "a validity window or a size is over the server's limit",
        "test one DID or one limit at a time",
    ):
        assert told in row[1]


def test_a_caller_with_no_trusted_key_learns_what_the_call_does_not_match():
    root, stranger, other = _signer(), _signer(), _signer()
    guard = _guard({"roots": [root.did], "acceptDelegates": True})

    def told(**change: Any) -> str:
        cred = _chained(stranger, other)
        cred["credentialSubject"]["intent"].update(change)
        return _sent(_ask(guard, cred))["detail"]

    # Nothing here is signed by a key the server trusts. The details repeat the
    # credential's own value, and the second one names this server's target.
    assert told(action="write") == "intent.action is 'write', called 'read'"
    assert told(target="x") == "intent.target is 'x', this server is 't'"
    assert told(resource="y") == "intent.resource does not match these arguments"
    row = next(r for r in _rows_of("12.4 Information Disclosure") if "trial credentials" in r[0])
    for words in (
        "the credential's action, target, resource or amount is not the one of this call",
        "what this server's own target name is",
        "can learn the target name",
    ):
        assert words in row[1]
    rows = _section("10.7 Policy File and Guard Rules (Informative)")
    assert "the detail repeats the credential's own value and names the called action" in rows


def test_the_relying_party_gets_the_code_the_answer_leaves_out():
    root, agent = _signer(), _signer()
    guard = _guard({"roots": [root.did], "acceptDelegates": True})
    changed = _set("parentCredential.credentialSubject.intent.action", "write")
    decision = _ask(guard, _chained(root, agent, link_edit=changed))
    assert not decision.allowed
    _check_code(decision, "link_signature_invalid")
    assert "code" not in _sent(decision)


class _Registry:
    def __init__(self, did: str) -> None:
        self.did = did

    async def is_revoked(self, did: str) -> bool:
        return did == self.did


def test_the_refusals_the_table_leaves_out_keep_their_own_reason():
    root, agent = _signer(), _signer()
    trust = {"roots": [root.did], "acceptDelegates": True}
    chained = _chained(root, agent)
    assert _ask(_guard(trust), chained).allowed
    # The holder of the last grant issued none, so the code is not owed.
    holder = _ask(_guard(trust, registry=_Registry(agent.did)), chained)
    assert (holder.allowed, holder.reason) == (False, "credential revoked")
    _check_code(holder, None, "delegation_revoked")
    unlisted = _ask(_guard(trust), agent.sign(INTENT))
    assert (unlisted.allowed, unlisted.reason) == (False, "untrusted issuer")
    _check_code(unlisted, None, "delegation_chain_required")
    # An issuer the policy lists, and accepts only under a chain.
    listed = _ask(_guard(dict(trust, issuers=[agent.did])), agent.sign(INTENT))
    assert (listed.allowed, listed.detail) == (False, "delegation chain required")
    _check_code(listed, "delegation_chain_required")
    assert _verified(root, agent, agent.sign(INTENT)).reason == "delegation_chain_required"


def test_an_agent_the_registry_revoked_ends_the_chain_below_its_grant():
    root, agent = _signer(), _signer()
    guard = _guard({"roots": [root.did], "acceptDelegates": True}, registry=_Registry(root.did))
    revoked = _ask(guard, _chained(root, agent))
    assert (revoked.allowed, revoked.reason) == (False, "credential revoked")
    # Section 9.6: for an agent a registry revoked, the code is a MAY.
    _check_code(revoked, None, "delegation_revoked")
    # The caller is told what the reason says, and not the code.
    assert "code" not in _sent(revoked)
    section = _section("9.6 Chain-Cascade Revocation")
    assert "a registry revoked the agent that issued its grant" in section
    assert "the verifier MAY report `delegation_revoked`" in section


def _listed_as(credential: Dict[str, Any]) -> Dict[str, str]:
    """An entry of a revoked list: the digest leaves the proof out."""
    return {"grant": grant_digest({k: v for k, v in credential.items() if k != "proof"})}


@pytest.mark.parametrize(
    "named,chained",
    [
        ("the root", True),
        ("the holder", True),
        ("the grant", True),
        ("the credential", True),
        ("the holder", False),
        ("the credential", False),
    ],
)
def test_a_server_can_revoke_for_itself(named, chained):
    root, agent = _signer(), _signer()
    credential = _chained(root, agent) if chained else agent.sign(INTENT)
    links = credential["credentialSubject"].get("delegationChain")
    entry = {
        "the root": lambda: {"did": root.did},
        "the holder": lambda: {"did": agent.did},
        "the grant": lambda: _listed_as(links[0]["parentCredential"]),
        "the credential": lambda: _listed_as(credential),
    }[named]()
    options = {"replay_store": False, "trusted_root": [root.did] if chained else None}
    key = agent.get_public_key_jwk()
    for held, valid in (([], True), ([entry], False)):
        text = json.dumps({"version": 1, "revoked": held})
        got = vouch.verify(credential, key, revoked_list=text, **options)
        assert got.valid is valid, got.reason
    # Section 9.6: this list holds for one server, which MAY give the code.
    _check_code(got, None, "delegation_revoked")


def test_a_revoked_credential_of_a_fleet_chain_is_refused():
    root, agent = _signer(), _signer()
    fleet = [root.sign(dict(INTENT, delegatee=agent.did)), agent.sign(INTENT)]
    keys = {root.did: root.get_public_key_multikey()}
    assert verify_delegated_chain(fleet, trusted_root=keys, replay_store=False).ok
    # A grant and its issuer are a link. The holder of the last grant is not.
    for revoked, owed in (
        (fleet[0]["id"], True),
        (root.did, True),
        (agent.did, False),
        (fleet[1]["id"], False),
    ):
        got = verify_delegated_chain(
            fleet, trusted_root=keys, revoked=[revoked], replay_store=False
        )
        assert not got.ok
        _check_code(got, "delegation_revoked", *([] if owed else [None]))


# ---------------------------------------------------------------------------
# Section 11.3: the action tree
# ---------------------------------------------------------------------------


def _mb(raw: bytes) -> str:
    return "u" + base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _root_as_the_report_says(actions: List[bytes]) -> str:
    """Steps 1 to 6 of Section 11.3, written out without the library."""
    if not actions:
        return _mb(hashlib.sha256(b"\x00").digest())
    level = [hashlib.sha256(b"\x00" + a).digest() for a in actions]
    while len(level) > 1:
        above = []
        for i in range(0, len(level) - 1, 2):
            above.append(hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest())
        if len(level) % 2:
            above.append(level[-1])
        level = above
    return _mb(level[0])


@pytest.mark.parametrize("n", range(0, 34))
def test_the_steps_of_the_report_give_the_root_the_code_gives(n):
    actions = [f"action-{i}".encode() for i in range(n)]
    root = compute_action_merkle_root(actions)
    assert root == _root_as_the_report_says(actions)
    assert re.fullmatch(r"u[A-Za-z0-9_-]{43}", root)
    if n:
        # The shape of RFC 6962, Section 2.1; only the empty tree differs.
        assert root == _mb(merkle_tree_hash(actions))
        assert compute_action_merkle_root(actions + actions[-1:]) != root
    else:
        assert root != _mb(merkle_tree_hash([]))


def test_the_example_values_of_the_report_are_the_computed_ones():
    actions = [b"action-0", b"action-1", b"action-2"]
    leaves = [hash_leaf(a) for a in actions]
    rows = {r[0]: r[1].strip("`") for r in _rows(_section("11.3 Heartbeat Request")) if len(r) == 2}
    assert {k: v for k, v in rows.items() if k != "Value"} == {
        "Leaf hash of `action-0`": _mb(leaves[0]),
        "Leaf hash of `action-1`": _mb(leaves[1]),
        "Leaf hash of `action-2`": _mb(leaves[2]),
        "Inner node above `action-0` and `action-1`": _mb(hash_node(leaves[0], leaves[1])),
        "`actionMerkleRoot`": compute_action_merkle_root(actions),
        "`actionMerkleRoot` of an empty interval": compute_action_merkle_root([]),
    }


def test_an_inner_node_is_not_an_action():
    a, b, c = (hash_leaf(x) for x in (b"action-0", b"action-1", b"action-2"))
    root = MerkleTree(leaves=[b"action-0", b"action-1", b"action-2"]).root()
    # The bytes below an inner node, given as an action, hash to another value.
    assert hash_leaf(a + b) != hash_node(a, b)
    assert compute_action_merkle_root([a + b, b"action-2"]) != _mb(root)
    beside = InclusionProof(leaf_index=0, steps=[ProofStep(sibling=c, is_right=True)])
    for forged in (a + b, hash_node(a, b)):
        assert not verify_inclusion(leaf=forged, proof=beside, root=root)
    # What the report says a list of leaf hashes does not show: how many
    # actions there were.
    assert root_from_leaf_hashes([hash_node(a, b), c]) == root


class _Clock:
    t = datetime(2026, 11, 10, 17, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.t


def _validated(change=None, actions=(b"action-0", b"action-1", b"action-2")):
    agent = vouch.AgentIdentity(persist=False)
    clock = _Clock()
    session = HeartbeatSession(subject_did=agent.did, signer=agent.signer)
    vitals = HeartbeatVitals(vitals_did="did:web:vitals.example", interval_seconds=60, clock=clock)
    for action in actions:
        session.record_action(action)
    req = session.build_request(now=clock())
    if change is not None:
        change(req)
    body = req.to_dict(resign=agent.signer)
    return vitals.validate(body), body


def test_a_heartbeat_carries_the_tree_of_the_report():
    # An interval with one action of zero bytes has the root of an empty one,
    # and the list of leaf hashes tells the two apart.
    assert compute_action_merkle_root([b""]) == compute_action_merkle_root([])
    for actions in ((b"action-0", b"action-1", b"action-2"), (b"",), ()):
        result, body = _validated(actions=actions)
        assert result.ok, result.reasons
        assert body["actionMerkleRoot"] == _root_as_the_report_says(list(actions))
        assert body["actionLeafHashes"] == [_mb(hash_leaf(a)) for a in actions]


def _set_root(value):
    return lambda req: setattr(req, "action_merkle_root", value)


@pytest.mark.parametrize(
    "root",
    [
        compute_action_merkle_root([b"action-0", b"action-1"]),
        compute_action_merkle_root([b"action-0", b"action-1", b"action-2", b"action-2"]),
        compute_action_merkle_root([]),
        compute_action_merkle_root([b"action-0", b"action-1", b"action-2"]) + "=",
        "sha256:591aff1c617d017943129b6f32dd9f1aae1b8ef433974d2b65fd842c25a5ee89",
    ],
    ids=["fewer actions", "last action repeated", "empty", "padded", "hex"],
)
def test_a_vitals_refuses_a_root_that_is_not_the_one_of_the_leaf_hashes(root):
    result, _ = _validated(_set_root(root))
    assert not result.ok
    assert result.reasons == ["action_merkle_root_mismatch"]


def _respell(change: Callable[[str], Any], index: int = 0) -> Callable[[Any], None]:
    def edit(req: Any) -> None:
        req.action_leaf_hashes = list(req.action_leaf_hashes)
        req.action_leaf_hashes[index] = change(req.action_leaf_hashes[index])

    return edit


def _other_last_character(text: str) -> str:
    """The same 32 bytes for a loose reader: only the unused bits differ."""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    return text[:-1] + alphabet[alphabet.index(text[-1]) + 1]


@pytest.mark.parametrize("index", [0, 2])
@pytest.mark.parametrize(
    "change",
    [
        lambda h: h[:20] + "\n" + h[20:],
        lambda h: h + "\n",
        lambda h: "m" + h[1:],
        lambda h: "U" + h[1:],
        lambda h: h[:-1],
        lambda h: h + "A",
        lambda h: h[1:],
        lambda h: "u" + "\u00e9" * 43,
        lambda h: "",
    ],
    ids=[
        "newline inside",
        "newline at the end",
        "base64 prefix",
        "upper-case prefix",
        "short",
        "long",
        "no prefix",
        "not ascii",
        "empty",
    ],
)
def test_a_vitals_refuses_a_leaf_hash_that_is_not_32_bytes_in_base64url(change, index):
    result, _ = _validated(_respell(change, index))
    assert (result.ok, result.reasons) == (False, ["action_leaf_hashes_invalid"])


@pytest.mark.parametrize("index", [0, 2])
@pytest.mark.parametrize(
    "change",
    [
        lambda h: h + "=",
        lambda h: h[:20] + "!*" + h[20:],
        lambda h: h.replace("_", "/").replace("-", "+") + "=",
        _other_last_character,
    ],
    ids=["padded", "other characters inside", "standard alphabet", "last character"],
)
def test_the_reference_vitals_refuses_the_same_bytes_in_another_spelling(change, index):
    # Section 11.3: a vitals service MAY refuse these, and the reference one does.
    # It reads each entry only in the spelling it writes, so one list of
    # hashes has one form.
    result, _ = _validated(_respell(change, index))
    assert (result.ok, result.reasons) == (False, ["action_leaf_hashes_invalid"])
    assert "The reference validator refuses such an entry" in _section("11.3 Heartbeat Request")


def test_a_vitals_refuses_a_heartbeat_without_leaf_hashes_by_default():
    result, _ = _validated(lambda req: setattr(req, "action_leaf_hashes", None))
    assert (result.ok, result.reasons) == (False, ["action_leaf_hashes_missing"])


# ---------------------------------------------------------------------------
# Internal references
# ---------------------------------------------------------------------------


def _numbered_headings() -> List[str]:
    return re.findall(r"^#+ (?:Appendix )?([A-D]|(?:\d+|[A-D])(?:\.\d+)*)[.:]? ", REPORT, re.M)


def _anchor(heading: str) -> str:
    kept = re.sub(r"[^\w\- ]", "", heading.strip().lower())
    return kept.replace(" ", "-")


def test_every_section_reference_has_a_section():
    headings = _numbered_headings()
    assert len(headings) == len(set(headings))
    number = r"(?:\d+|[A-D])(?:\.\d+)+|\d+"
    missing = []
    for n, line in enumerate(LINES, 1):
        # References into other documents name them: "Section 2.1 of [RFC 6962]".
        line = re.sub(r"Section [\d.]+ of \[(?:RFC|FIPS|VC)[^\]]*\]", "", line)
        for match in re.finditer(
            rf"Sections? ({number})((?:(?:,| and| to|, and) (?:{number}))*)", line
        ):
            for ref in [match.group(1)] + re.findall(number, match.group(2)):
                if ref not in headings:
                    missing.append((n, ref))
        for ref in re.findall(r"\((\d+\.\d+)[,)]", line):
            if ref not in headings:
                missing.append((n, ref))
        for ref in re.findall(r"Appendix ([A-D](?:\.\d+)?)", line):
            # C.1 to C.15 are items of the list in Appendix C.
            if ref not in headings and f"- **{ref} " not in REPORT:
                missing.append((n, ref))
    assert not missing


def test_every_link_inside_the_report_has_a_heading():
    anchors = {_anchor(h) for h in re.findall(r"^#+ (.+)$", REPORT, re.M)}
    links = re.findall(r"\]\(#([^)]+)\)", REPORT)
    assert links and set(links) <= anchors


def test_the_table_of_contents_lists_every_top_section_in_order():
    toc = re.findall(r"^\d+\. \[([^\]]+)\]\(#", _section("Table of Contents"), re.M)
    after = REPORT[REPORT.index("## Table of Contents") + 1 :]
    tops = [re.sub(r"^\d+\. ", "", h) for h in re.findall(r"^## (.+)$", after, re.M)]
    assert toc == tops


def test_the_report_has_no_em_dash():
    assert "\u2014" not in REPORT
