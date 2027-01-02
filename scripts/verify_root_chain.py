#!/usr/bin/env python3
"""Check what the Vouch Protocol root signs, offline, against the DID documents
in this repository.

The root identity, did:web:vouch-protocol.org, signs four public files: three
grants, one for each badge issuer, and the root status list. This script checks
all of them against the root DID document in the repository, with no network:

  python scripts/verify_root_chain.py

The root signed as did:web:vouch-protocol.com before the move to .org. It is
the same key under its earlier name, and the badges signed then carry their
grant inside them. So the .com DID documents stay published (under
website/public/.well-known/com/, with the same keys), and this script checks
that each one is still the twin of its .org document.

The badge workflows use it to check a freshly minted badge before they publish
it. A badge passes when its own signature verifies against its issuer's DID
document and its delegation chain leads back to the root, under either name:

  python scripts/verify_root_chain.py --badge credential.json

Every did:web lookup is answered from the files under website/public, so the
result is the same on any machine and never depends on what is live.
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

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Check with the library from this same tree, so the rules applied are the
# ones in this commit (a checkout elsewhere may be installed as "vouch").
if os.path.isfile(os.path.join(REPO_ROOT, "vouch", "__init__.py")) and REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

# The root, and the name it signed under before the move to .org.
ROOT_DID = "did:web:vouch-protocol.org"
EARLIER_ROOT_DID = "did:web:vouch-protocol.com"
ROOT_HOST = "vouch-protocol.org"
ROOT_KEY_1 = ROOT_DID + "#key-1"
ROOT_KEY_2 = ROOT_DID + "#key-2"
ROOT_DID_DOCUMENT = "website/public/.well-known/did.json"
# The .com documents: the same keys under the earlier names.
EARLIER_DID_FOLDER = "website/public/.well-known/com"
STATUS_LIST = "website/public/credentials/status/org-1.json"
STATUS_LIST_URL = "https://vouch-protocol.org/credentials/status/org-1.json"
# A badge's chain may start at either name of the root, and nowhere else.
TRUSTED_ROOTS = (ROOT_DID, EARLIER_ROOT_DID)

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
    """One root grant: who signs it, who it names, what it covers, and who
    uses it.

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
    root: str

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
        delegatee=ROOT_DID + ":contributors",
        # Badges bind to a pull request URL under the repository.
        resource="https://github.com/vouch-protocol/vouch",
        role="verified-contributor-issuer",
        did_document="website/public/contributors/did.json",
        workflows=("verified-contributor.yml", "issue-contributor-cert.yml"),
        root=ROOT_DID,
    ),
    GrantSpec(
        name="adopter",
        path="adopters/delegation.json",
        delegatee=ROOT_DID + ":adopters",
        # Badges bind to https://vouch-protocol.com/adopters/<slug>. The
        # resource is a name inside signed grants and badges, not a page, so
        # it keeps its .com spelling: changing it would make every adopter
        # certificate signed before the move fall outside the new grant.
        resource="https://vouch-protocol.com/adopters",
        role="verified-adopter-issuer",
        did_document="website/public/adopters/did.json",
        workflows=("issue-adopter-cert.yml",),
        root=ROOT_DID,
    ),
    GrantSpec(
        name="conformance",
        path="conformance/delegation.json",
        delegatee=ROOT_DID + ":conformance",
        # The workflow certifies this repository, so badges bind to it.
        resource="https://github.com/vouch-protocol/vouch",
        role="conformance-issuer",
        did_document="website/public/conformance/did.json",
        workflows=("verified-conformance.yml",),
        root=ROOT_DID,
    ),
)

# The badge issuers, by the folder their DID path and grant use.
ISSUER_KINDS = ("contributors", "adopters", "conformance")

# The DID documents that must list an ML-DSA-44 key under assertionMethod,
# so everything they sign carries a post-quantum proof and a verifier can
# require it. Dropping #key-2 from any of them fails this check. The .com
# contributor and adopter documents are not here: the badges signed under
# them carry the Ed25519 proof alone.
PINNED_POST_QUANTUM = (
    ROOT_DID,
    EARLIER_ROOT_DID,
    ROOT_DID + ":contributors",
    ROOT_DID + ":adopters",
    ROOT_DID + ":conformance",
    EARLIER_ROOT_DID + ":conformance",
)


class CheckError(Exception):
    """A file cannot be read or checked at all."""


# ---------------------------------------------------------------------------
# DID documents from the repository
# ---------------------------------------------------------------------------


def did_document_path(repo: str, did: str) -> str:
    """Where this repository publishes the DID document of ``did``: the .org
    documents where the site serves them, the .com ones under
    website/public/.well-known/com/.

    Raises:
      CheckError: ``did`` is neither name of the root nor one of their
        paths (only those are published here).
    """
    places = (
        (ROOT_DID, "website/public", ROOT_DID_DOCUMENT),
        (EARLIER_ROOT_DID, EARLIER_DID_FOLDER, EARLIER_DID_FOLDER + "/did.json"),
    )
    for root, folder, own in places:
        if did == root:
            return os.path.join(repo, own)
        prefix = root + ":"
        if isinstance(did, str) and did.startswith(prefix):
            parts = did[len(prefix) :].split(":")
            for part in parts:
                if not part or part in (".", "..") or any(ch in part for ch in "/\\%"):
                    raise CheckError(f"{did!r} is not published in this repository")
            return os.path.join(repo, folder, *parts, "did.json")
    raise CheckError(f"{did!r} is not published in this repository")


def badge_issuer(parent: Any, kind: str) -> str:
    """The DID a badge of ``kind`` ("contributors", "adopters" or
    "conformance") is signed as: the one its grant (or the last grant of a
    chain, root first) names as delegatee, or the .org issuer when there is
    no grant.

    Raises:
      ValueError: the grant names anyone but the project's own issuer of
        that kind, under either name of the root.
    """
    if kind not in ISSUER_KINDS:
        raise ValueError(f"{kind!r} is not a badge issuer")
    grant = parent[-1] if isinstance(parent, list) and parent else parent
    if grant is None:
        return f"{ROOT_DID}:{kind}"
    delegatee = intent_of(grant).get("delegatee")
    allowed = [f"{root}:{kind}" for root in TRUSTED_ROOTS]
    if delegatee not in allowed:
        raise ValueError(
            f"the grant names {delegatee!r} as its delegatee, not {' or '.join(allowed)}"
        )
    return delegatee


def issuer_mldsa(did: str, env_name: str, repo: str = REPO_ROOT) -> Optional[Tuple[bytes, bytes]]:
    """The issuer's ML-DSA-44 key pair (public, secret), or None when the
    issuer's DID document in ``repo`` lists no #key-2.

    The document decides. With no #key-2 listed the badge carries the Ed25519
    proof alone, and a secret set in ``env_name`` is not used, so the secret
    can be stored before or after the key is published. Once #key-2 is
    listed the secret is required, and the public key worked out from it must
    be the listed one, so a badge never names a key verifiers cannot find.

    Raises:
      ValueError: the document lists #key-2 and the secret is missing, is
        not an ML-DSA-44 key, or is not the listed key.
    """
    import base64

    from vouch.crypto.mldsa_check import mldsa_public_from_secret
    from vouch.did import web as did_web

    try:
        document = load_json(did_document_path(repo, did))
        listed: Optional[bytes] = did_web.DIDDocument.from_json(document).assertion_key(
            did, did + "#key-2", "ML-DSA"
        )
    except (CheckError, ValueError):
        listed = None
    if listed is None:
        return None
    encoded = os.getenv(env_name)
    if not encoded:
        raise ValueError(
            f"the DID document of {did} lists an ML-DSA-44 key at #key-2, so its badges "
            f"carry both proofs: set {env_name}"
        )
    try:
        secret = base64.b64decode(encoded.strip(), validate=True)
    except ValueError:
        secret = b""
    public = mldsa_public_from_secret(secret) if secret else None
    if public is None:
        raise ValueError(f"{env_name} is not an ML-DSA-44 secret key")
    if public != listed:
        raise ValueError(
            f"{env_name} does not match the ML-DSA-44 key the DID document of {did} lists at #key-2"
        )
    return public, secret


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


def lists_post_quantum_key(document: Dict[str, Any], did: str) -> bool:
    """True when the DID document of ``did`` lists an ML-DSA-44 key under
    assertionMethod. Every verifier then requires a post-quantum proof on
    everything ``did`` signs (the downgrade rule)."""
    from vouch.did import web as did_web

    return did_web.DIDDocument.from_json(document).publishes_mldsa_assertion_key(did)


def status_key_resolver(document: Dict[str, Any]) -> Callable[[str, str], Any]:
    """Keys for a status list proof: the assertionMethod key the proof names,
    under the same rules every verifier applies."""
    from vouch.did import web as did_web

    parsed = did_web.DIDDocument.from_json(document)

    def resolve(issuer: str, verification_method: str) -> Any:
        for algorithm in ("Ed25519", "ML-DSA"):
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
    credential: Dict[str, Any],
    documents: LocalDocuments,
    now: datetime,
    as_grant: bool = False,
    require_post_quantum: bool = False,
) -> Any:
    import vouch

    with offline_resolution(documents):
        return vouch.verify(
            credential,
            trusted_root=list(TRUSTED_ROOTS),
            now=now,
            # Each signer's own DID document says whether it signs with both
            # proofs: one that lists an ML-DSA-44 key under assertionMethod
            # must, and the verifier requires it (the downgrade rule). Every
            # .org signer's document must list one (PINNED_POST_QUANTUM). The
            # .com contributor and adopter documents list only their Ed25519
            # key, because the badges signed under them carry that one proof.
            require_post_quantum=require_post_quantum,
            replay_store=False,
            status_fetch=documents.status_fetch,
            as_grant=as_grant,
        )


# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------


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
    if issuer != spec.root:
        problems.append(f"it is issued by {issuer!r}, not {spec.root}")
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
    classical = [path for path, credential in signed if not is_post_quantum(credential)]
    if classical:
        problems.append(
            "it lists a post-quantum key under assertionMethod, so every verifier "
            "requires a post-quantum proof on everything the root signs, but "
            + ", ".join(classical)
            + " carry only an Ed25519 proof"
        )
    return problems


def _twin(did: str) -> str:
    """The same DID under the root's other name."""
    for mine, other in ((ROOT_DID, EARLIER_ROOT_DID), (EARLIER_ROOT_DID, ROOT_DID)):
        if did == mine or did.startswith(mine + ":"):
            return other + did[len(mine) :]
    raise ValueError(f"{did!r} is not a project DID")


def _ed25519_key(document: Dict[str, Any], did: str) -> bytes:
    from vouch.did import web as did_web

    return did_web.DIDDocument.from_json(document).assertion_key(did, did + "#key-1", "Ed25519")


def published_document_problems(documents: LocalDocuments) -> List[str]:
    """Whether every project DID document is in place: each .org document and
    its .com twin name each other under alsoKnownAs and hold the same Ed25519
    key, and every document in :data:`PINNED_POST_QUANTUM` lists an ML-DSA-44
    key under assertionMethod. Empty when they are."""
    problems: List[str] = []
    for suffix in ("",) + tuple(":" + kind for kind in ISSUER_KINDS):
        org, com = ROOT_DID + suffix, EARLIER_ROOT_DID + suffix
        try:
            pair = {did: documents.raw(did) for did in (org, com)}
        except CheckError as e:
            problems.append(str(e))
            continue
        for did, document in pair.items():
            if document.get("id") != did:
                problems.append(f"the DID document of {did} has another id")
            elif document.get("alsoKnownAs") != [_twin(did)]:
                problems.append(
                    f"the DID document of {did} does not name {_twin(did)} as alsoKnownAs"
                )
        try:
            if _ed25519_key(pair[org], org) != _ed25519_key(pair[com], com):
                problems.append(f"{org} and {com} list different Ed25519 keys at #key-1")
        except ValueError as e:
            problems.append(f"{org} or {com} has no usable #key-1 ({e})")
    for did in PINNED_POST_QUANTUM:
        try:
            document = documents.raw(did)
        except CheckError:
            continue  # reported above
        if not lists_post_quantum_key(document, did):
            problems.append(
                f"the DID document of {did} lists no ML-DSA-44 key under assertionMethod, "
                "so what it signs could drop its post-quantum proof"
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
    """Check the three grants, the status list and the DID documents.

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
        return Report(lines, [str(e)] + published_document_problems(documents))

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
    else:
        lines.append(
            f"ok  {ROOT_DID_DOCUMENT}: everything the root signs carries a post-quantum proof"
        )

    found = published_document_problems(documents)
    if found:
        problems += found
    else:
        lines.append(
            "ok  every .org DID document and its .com twin hold the same key, and "
            f"{len(PINNED_POST_QUANTUM)} documents list an ML-DSA-44 key under assertionMethod"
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
    # A pinned issuer must sign with both proofs, whatever the checked-out
    # DID document says: a document that lost its #key-2 must not let an
    # Ed25519-only badge through.
    issuer = badge.get("issuer")
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    if not isinstance(issuer, str) or not issuer:
        return ["its issuer is neither a DID nor an object with a DID as its id"]
    pinned = issuer in PINNED_POST_QUANTUM
    if pinned:
        problems = []
        try:
            if not lists_post_quantum_key(documents.raw(issuer), issuer):
                problems.append(
                    f"the DID document of {issuer} lists no ML-DSA-44 key under "
                    "assertionMethod, and it must"
                )
        except CheckError as e:
            problems.append(str(e))
        if not is_post_quantum(badge):
            problems.append(f"it carries no ML-DSA-44 proof, and every badge from {issuer} must")
        if problems:
            return problems
    outcome = _verify(badge, documents, now, require_post_quantum=pinned)
    roots = " or ".join(TRUSTED_ROOTS)
    if not outcome[0]:
        return [f"it does not verify with trusted root {roots} ({outcome.reason})"]
    links = outcome[1].delegation_chain
    if not links or links[0].issuer not in TRUSTED_ROOTS:
        return [f"its chain does not start at {roots}"]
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
                print(f"ok  {path}: verifies, and its chain leads back to the root")
        return 1 if failed else 0

    report = check_root_files(args.repo, now, documents)
    for line in report.lines:
        print(line)
    for problem in report.problems:
        print(f"FAIL {problem}")
    if report.ok:
        print("All the root's files check out against the DID documents.")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
