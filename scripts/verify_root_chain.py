#!/usr/bin/env python3
"""Check what the Vouch Protocol root signs, offline, against the DID documents
in this repository.

The root identity (did:web:vouch-protocol.com) signs four public files: three
grants, one for each badge issuer, and the root status list. This script checks
all of them against the root DID document in the repository, with no network:

  python scripts/verify_root_chain.py

The badge workflows use it to check a freshly minted badge before they publish
it. A badge passes when its own signature verifies against its issuer's DID
document and its delegation chain leads back to the root, with
did:web:vouch-protocol.com as the only trusted starting point:

  python scripts/verify_root_chain.py --badge credential.json

Every did:web lookup is answered from the files under website/public (the same
files the site serves on vouch-protocol.com), so the result is the same on any
machine and never depends on what is live.
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import json
import os
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

ROOT_DID = "did:web:vouch-protocol.com"
ROOT_HOST = "vouch-protocol.com"
ROOT_KEY_1 = ROOT_DID + "#key-1"
ROOT_KEY_2 = ROOT_DID + "#key-2"
ROOT_DID_DOCUMENT = "website/public/.well-known/did.json"
STATUS_LIST = "website/public/credentials/status/1.json"
STATUS_LIST_URL = "https://vouch-protocol.com/credentials/status/1.json"
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Check with the library from this same tree, so the rules applied are the
# ones in this commit (a checkout elsewhere may be installed as "vouch").
if os.path.isfile(os.path.join(REPO_ROOT, "vouch", "__init__.py")) and REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

# What a badge issuer may do under its grant. Every badge workflow signs
# "attest" credentials and none of them delegates further, so the grant gives
# "attest" and nothing more.
GRANT_ACTION = ["attest"]
# A status list that expires within this many days is flagged, so it is
# re-signed in time.
STATUS_LIST_WARN_DAYS = 21

_EDDSA = "eddsa-jcs-2022"
_MLDSA = "mldsa44-jcs-2024"


@dataclass(frozen=True)
class GrantSpec:
    """One root grant: who it names, what it covers, and who uses it.

    Each value was read off the grant published before the re-mint (its
    ``target`` named the issuer, which a grant now names as its ``delegatee``)
    and off the workflow and mint script that sign badges under it.
    """

    name: str
    path: str
    delegatee: str
    resource: str
    role: str
    did_document: str
    workflows: Tuple[str, ...]

    def intent(self) -> Dict[str, Any]:
        """The intent the root signs for this grant."""
        return {
            "action": list(GRANT_ACTION),
            "resource": self.resource,
            "role": self.role,
            "delegatee": self.delegatee,
        }


GRANTS: Tuple[GrantSpec, ...] = (
    GrantSpec(
        name="contributor",
        path="contributors/delegation.json",
        delegatee="did:web:vouch-protocol.com:contributors",
        # Badges bind to a pull request URL under the repository.
        resource="https://github.com/vouch-protocol/vouch",
        role="verified-contributor-issuer",
        did_document="website/public/contributors/did.json",
        workflows=("verified-contributor.yml", "issue-contributor-cert.yml"),
    ),
    GrantSpec(
        name="adopter",
        path="adopters/delegation.json",
        delegatee="did:web:vouch-protocol.com:adopters",
        # Badges bind to https://vouch-protocol.com/adopters/<slug>.
        resource="https://vouch-protocol.com/adopters",
        role="verified-adopter-issuer",
        did_document="website/public/adopters/did.json",
        workflows=("issue-adopter-cert.yml",),
    ),
    GrantSpec(
        name="conformance",
        path="conformance/delegation.json",
        delegatee="did:web:vouch-protocol.com:conformance",
        # The workflow certifies this repository, so badges bind to it.
        resource="https://github.com/vouch-protocol/vouch",
        role="conformance-issuer",
        did_document="website/public/conformance/did.json",
        workflows=("verified-conformance.yml",),
    ),
)


class CheckError(Exception):
    """A file cannot be read or checked at all."""


# ---------------------------------------------------------------------------
# DID documents from the repository
# ---------------------------------------------------------------------------


def did_document_path(repo: str, did: str) -> str:
    """Where this repository publishes the DID document of ``did``.

    Raises:
      CheckError: ``did`` is not did:web:vouch-protocol.com or one of its
        paths (only those are published here).
    """
    if did == ROOT_DID:
        return os.path.join(repo, ROOT_DID_DOCUMENT)
    prefix = ROOT_DID + ":"
    if not isinstance(did, str) or not did.startswith(prefix):
        raise CheckError(f"{did!r} is not published in this repository")
    parts = did[len(prefix) :].split(":")
    for part in parts:
        if not part or part in (".", "..") or any(ch in part for ch in "/\\%"):
            raise CheckError(f"{did!r} is not published in this repository")
    return os.path.join(repo, "website", "public", *parts, "did.json")


def load_json(path: str) -> Any:
    """The JSON in ``path``.

    Raises:
      CheckError: the file is missing or is not JSON.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        raise CheckError(f"{path} is missing") from None
    except ValueError as e:
        raise CheckError(f"{path} is not JSON ({e})") from None


class LocalDocuments:
    """did:web documents read from the repository, with optional stand-ins.

    ``overrides`` maps a DID to the document to answer for it instead of the
    file (a document about to be written, or a stand-in issuer for a test
    badge). A DID with neither is unresolvable.
    """

    def __init__(self, repo: str, overrides: Optional[Mapping[str, Dict[str, Any]]] = None):
        self.repo = repo
        self.overrides: Dict[str, Dict[str, Any]] = dict(overrides or {})

    def raw(self, did: str) -> Dict[str, Any]:
        if did in self.overrides:
            return copy.deepcopy(self.overrides[did])
        document = load_json(did_document_path(self.repo, did))
        if not isinstance(document, dict):
            raise CheckError(f"the DID document of {did} is not a JSON object")
        return document

    def resolve(self, did: str, *args: Any, **kwargs: Any) -> Any:
        """Stands in for ``vouch.did.web.resolve_did_web_sync``."""
        from vouch.did import web as did_web

        return did_web.DIDDocument.from_json(self.raw(did))

    def with_overrides(self, overrides: Mapping[str, Dict[str, Any]]) -> "LocalDocuments":
        merged = dict(self.overrides)
        merged.update(overrides)
        return LocalDocuments(self.repo, merged)

    def status_fetch(self, url: str) -> Dict[str, Any]:
        """The root status list from the repository; any other URL fails."""
        if url != STATUS_LIST_URL:
            raise CheckError(f"{url} is not published in this repository")
        return load_json(os.path.join(self.repo, STATUS_LIST))


@contextlib.contextmanager
def offline_resolution(documents: LocalDocuments) -> Iterator[None]:
    """Answer every did:web lookup inside vouch from ``documents``, so nothing
    is fetched from the network while the block runs."""
    from vouch.did import web as did_web

    real = did_web.resolve_did_web_sync
    did_web.resolve_did_web_sync = documents.resolve
    try:
        yield
    finally:
        did_web.resolve_did_web_sync = real


# ---------------------------------------------------------------------------
# Small readers
# ---------------------------------------------------------------------------


def proofs_of(credential: Any) -> List[Dict[str, Any]]:
    raw = credential.get("proof") if isinstance(credential, dict) else None
    members = raw if isinstance(raw, list) else [raw] if isinstance(raw, dict) else []
    return [p for p in members if isinstance(p, dict)]


def is_post_quantum(credential: Any) -> bool:
    """True when the credential carries a proof set: an Ed25519 proof and an
    ML-DSA-44 proof."""
    suites = sorted(str(p.get("cryptosuite")) for p in proofs_of(credential))
    return suites == [_EDDSA, _MLDSA]


def proof_label(credential: Any) -> str:
    return "Ed25519 + ML-DSA-44 proof set" if is_post_quantum(credential) else "Ed25519 proof"


def intent_of(credential: Any) -> Dict[str, Any]:
    subject = credential.get("credentialSubject") if isinstance(credential, dict) else None
    intent = subject.get("intent") if isinstance(subject, dict) else None
    return intent if isinstance(intent, dict) else {}


def lists_post_quantum_key(root_document: Dict[str, Any]) -> bool:
    """True when the root DID document lists an ML-DSA-44 key under
    assertionMethod. Every verifier then requires a post-quantum proof on
    everything the root signs (the downgrade rule)."""
    from vouch.did import web as did_web

    return did_web.DIDDocument.from_json(root_document).publishes_mldsa44_assertion_key(ROOT_DID)


def status_key_resolver(document: Dict[str, Any]) -> Callable[[str, str], Any]:
    """Keys for a status list proof: the assertionMethod key the proof names,
    under the same rules every verifier applies."""
    from vouch.did import web as did_web

    parsed = did_web.DIDDocument.from_json(document)

    def resolve(issuer: str, verification_method: str) -> Any:
        for algorithm in ("Ed25519", "ML-DSA-44"):
            try:
                return parsed.assertion_key(issuer, verification_method, algorithm)
            except ValueError:
                continue
        return None

    return resolve


def revoked_indexes(status_list: Dict[str, Any]) -> List[int]:
    """Every index whose bit is set in the list.

    Raises:
      CheckError: the encoded list is malformed.
    """
    from vouch.status.list import StatusListError, decode_bitstring

    subject = status_list.get("credentialSubject") if isinstance(status_list, dict) else None
    encoded = subject.get("encodedList") if isinstance(subject, dict) else None
    try:
        bits = decode_bitstring(encoded)
    except StatusListError as e:
        raise CheckError(f"the status list's encodedList is malformed ({e})") from None
    found: List[int] = []
    for byte_index, byte in enumerate(bits):
        if not byte:
            continue
        for bit in range(8):
            if byte & (1 << (7 - bit)):
                found.append(byte_index * 8 + bit)
    return found


def _when(value: Any) -> Optional[datetime]:
    from vouch.timefmt import ProtocolTimeError, parse_protocol_time

    try:
        return parse_protocol_time(value)
    except ProtocolTimeError:
        return None


def _verify(
    credential: Dict[str, Any], documents: LocalDocuments, now: datetime, as_grant: bool = False
) -> Any:
    import vouch

    with offline_resolution(documents):
        return vouch.verify(
            credential,
            trusted_roots=[ROOT_DID],
            now=now,
            replay_store=False,
            status_fetch=documents.status_fetch,
            as_grant=as_grant,
        )


# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------


def grant_problems(
    grant: Any, spec: GrantSpec, documents: LocalDocuments, now: datetime
) -> List[str]:
    """Why ``grant`` is not a good root grant for ``spec``; empty when it is."""
    if not isinstance(grant, dict):
        return ["it is not a JSON object"]
    problems: List[str] = []
    intent = intent_of(grant)
    subject = grant.get("credentialSubject")
    issuer = grant.get("issuer")
    if issuer != ROOT_DID:
        problems.append(f"it is issued by {issuer!r}, not {ROOT_DID}")
    delegatee = intent.get("delegatee")
    if not isinstance(delegatee, str) or not delegatee:
        problems.append(
            "it names no delegatee, so the badge issuer cannot sign under it "
            "and a badge chained to it does not verify"
        )
    elif delegatee != spec.delegatee:
        problems.append(f"it names delegatee {delegatee!r}, not {spec.delegatee}")
    for field, expected in (
        ("action", list(GRANT_ACTION)),
        ("resource", spec.resource),
        ("role", spec.role),
    ):
        if intent.get(field) != expected:
            problems.append(f"its {field} is {intent.get(field)!r}, not {expected!r}")
    if "target" in intent:
        problems.append("it names a target; a root grant leaves the target to each badge")
    if isinstance(subject, dict) and (
        "parentGrantDigest" in subject or subject.get("delegationChain")
    ):
        problems.append("it names a parent grant, so it is not a root grant")
    # A root grant is checked as a grant: it leaves the target to each badge.
    outcome = _verify(grant, documents, now, as_grant=True)
    if not outcome[0]:
        problems.append(f"it does not verify against the root DID document ({outcome.reason})")
    try:
        documented = documents.raw(spec.delegatee)
    except CheckError as e:
        problems.append(str(e))
    else:
        if documented.get("id") != spec.delegatee:
            problems.append(f"the DID document of {spec.delegatee} has another id")
    return problems


def status_list_problems(
    status_list: Any, root_document: Dict[str, Any], now: datetime
) -> List[str]:
    """Why the root status list is not good; empty when it is."""
    from vouch.status.list import verify_status_list_signature

    if not isinstance(status_list, dict):
        return ["it is not a JSON object"]
    problems: List[str] = []
    subject = status_list.get("credentialSubject")
    subject = subject if isinstance(subject, dict) else {}
    if status_list.get("issuer") != ROOT_DID:
        problems.append(f"it is issued by {status_list.get('issuer')!r}, not {ROOT_DID}")
    if status_list.get("id") != STATUS_LIST_URL:
        problems.append(f"its id is {status_list.get('id')!r}, not {STATUS_LIST_URL}")
    if subject.get("statusPurpose") != "revocation":
        problems.append("its statusPurpose is not revocation")
    if not verify_status_list_signature(
        status_list, key_resolver=status_key_resolver(root_document), now=now
    ):
        problems.append("its signature does not verify against the root DID document")
    start, end = _when(status_list.get("validFrom")), _when(status_list.get("validUntil"))
    if start is None or end is None:
        problems.append("its validity window is malformed")
    elif not start <= now + timedelta(seconds=30) < end + timedelta(seconds=30):
        problems.append(
            f"it is not valid now (valid {status_list['validFrom']} to {status_list['validUntil']})"
        )
    try:
        revoked_indexes(status_list)
    except CheckError as e:
        problems.append(str(e))
    return problems


def did_document_problems(root_document: Any, grants: Sequence[Any], status_list: Any) -> List[str]:
    """Whether the root DID document fits what the root signed; empty when it
    does."""
    from vouch.did import web as did_web

    if not isinstance(root_document, dict) or root_document.get("id") != ROOT_DID:
        return [f"it is not the DID document of {ROOT_DID}"]
    problems: List[str] = []
    try:
        did_web.DIDDocument.from_json(root_document).assertion_key(ROOT_DID, ROOT_KEY_1, "Ed25519")
    except ValueError as e:
        problems.append(f"{ROOT_KEY_1} is not an Ed25519 assertion key ({e})")
    signed = [(spec.path, grant) for spec, grant in zip(GRANTS, grants)] + [
        (STATUS_LIST, status_list)
    ]
    if lists_post_quantum_key(root_document):
        classical = [path for path, credential in signed if not is_post_quantum(credential)]
        if classical:
            problems.append(
                "it lists a post-quantum key under assertionMethod, so every verifier "
                "requires a post-quantum proof on everything the root signs, but "
                + ", ".join(classical)
                + " carry only an Ed25519 proof"
            )
    elif is_post_quantum(status_list):
        problems.append(
            f"the status list carries a post-quantum proof, but {ROOT_KEY_2} is not "
            "under assertionMethod, so a verifier has no key to check it with"
        )
    return problems


@dataclass
class Report:
    lines: List[str]
    problems: List[str]

    @property
    def ok(self) -> bool:
        return not self.problems


def check_root_files(
    repo: str,
    now: Optional[datetime] = None,
    documents: Optional[LocalDocuments] = None,
    grants: Optional[Sequence[Any]] = None,
    status_list: Optional[Any] = None,
) -> Report:
    """Check the three grants, the status list and the root DID document.

    The files are read from ``repo`` unless they are passed in (the re-mint
    passes what it is about to write, together with ``documents`` that answer
    with the new root DID document).
    """
    moment = now or datetime.now(timezone.utc)
    documents = documents or LocalDocuments(repo)
    lines: List[str] = []
    problems: List[str] = []
    try:
        root_document = documents.raw(ROOT_DID)
        if grants is None:
            grants = [load_json(os.path.join(repo, spec.path)) for spec in GRANTS]
        if status_list is None:
            status_list = load_json(os.path.join(repo, STATUS_LIST))
    except CheckError as e:
        return Report(lines, [str(e)])

    for spec, grant in zip(GRANTS, grants):
        found = grant_problems(grant, spec, documents, moment)
        if found:
            problems += [f"{spec.path}: {p}" for p in found]
            continue
        lines.append(
            f"ok  {spec.path}: grant to {spec.delegatee}, attest under {spec.resource}, "
            f"{proof_label(grant)}, valid until {grant['validUntil']}"
        )

    found = status_list_problems(status_list, root_document, moment)
    if found:
        problems += [f"{STATUS_LIST}: {p}" for p in found]
    else:
        revoked = revoked_indexes(status_list)
        lines.append(
            f"ok  {STATUS_LIST}: {proof_label(status_list)}, "
            f"{len(revoked)} revoked index(es) {revoked}, valid until {status_list['validUntil']}"
        )
        end = _when(status_list["validUntil"])
        if end is not None and end - moment < timedelta(days=STATUS_LIST_WARN_DAYS):
            lines.append(
                f"note {STATUS_LIST} expires on {status_list['validUntil']}: re-sign it soon "
                "with scripts/sign_root_status_list.py"
            )

    found = did_document_problems(root_document, grants, status_list)
    if found:
        problems += [f"{ROOT_DID_DOCUMENT}: {p}" for p in found]
    elif lists_post_quantum_key(root_document):
        lines.append(
            f"ok  {ROOT_DID_DOCUMENT}: {ROOT_KEY_2} is under assertionMethod and "
            "everything the root signs carries a post-quantum proof"
        )
    else:
        lines.append(
            f"ok  {ROOT_DID_DOCUMENT}: no post-quantum key under assertionMethod, so "
            "verifiers check the root's Ed25519 proofs"
        )
    return Report(lines, problems)


def badge_problems(badge: Any, documents: LocalDocuments, now: datetime) -> List[str]:
    """Why ``badge`` does not verify back to the root; empty when it does."""
    if not isinstance(badge, dict):
        return ["it is not a JSON object"]
    subject = badge.get("credentialSubject")
    chain = subject.get("delegationChain") if isinstance(subject, dict) else None
    if not isinstance(chain, list) or not chain:
        return ["it carries no delegation chain back to the root"]
    outcome = _verify(badge, documents, now)
    if not outcome[0]:
        return [f"it does not verify with trusted root {ROOT_DID} ({outcome.reason})"]
    links = outcome[1].delegation_chain
    if not links or links[0].issuer != ROOT_DID:
        return [f"its chain does not start at {ROOT_DID}"]
    return []


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check the root's signed files, or a badge, offline against the "
        "DID documents in this repository."
    )
    parser.add_argument("--repo", default=REPO_ROOT, help="repository root (default: this one)")
    parser.add_argument(
        "--badge",
        action="append",
        default=[],
        metavar="FILE",
        help="check this badge instead: its chain must lead back to the root (repeatable)",
    )
    args = parser.parse_args(argv)
    now = datetime.now(timezone.utc)
    documents = LocalDocuments(args.repo)

    if args.badge:
        failed = False
        for path in args.badge:
            try:
                badge = load_json(path)
            except CheckError as e:
                print(f"FAIL {e}")
                failed = True
                continue
            found = badge_problems(badge, documents, now)
            if found:
                failed = True
                print(f"FAIL {path}: " + "; ".join(found))
            else:
                print(f"ok  {path}: verifies, and its chain leads back to {ROOT_DID}")
        return 1 if failed else 0

    report = check_root_files(args.repo, now, documents)
    for line in report.lines:
        print(line)
    for problem in report.problems:
        print(f"FAIL {problem}")
    if report.ok:
        print("All the root's files check out against the root DID document.")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
