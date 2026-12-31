#!/usr/bin/env python3
"""
04_revocation_registry.py - Try revocation for real

Vouch Protocol runs a test revocation registry at
https://revocation.vouch-protocol.com. It is a test registry: its lists cover
only the test identities on that host and never any real credential. Anyone
can get a credential its issuer signs, so never trust that host or any DID on
it by domain.

This example:

  1. Verifies two ready-made credentials, one good and one revoked.
  2. Checks three test agents against the DID-level revocation list.
  3. Mints a live credential, verifies it, revokes it, and verifies it again.

Run:
  python examples/04_enterprise/04_revocation_registry.py
  python examples/04_enterprise/04_revocation_registry.py --offline

With --offline the same steps run against a stand-in for the registry, built
at the bottom of this file, so the example also works with no network. If the
live registry cannot be reached, the example says so in one line and suggests
--offline.
"""

import argparse
import asyncio
import hashlib
import hmac
import json
import secrets
import sys
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from vouch import Verifier
from vouch.status.registry import HTTPRevocationStore, RevocationUnavailable
from vouch.net.fetch import StatusListFetcher

LIVE_HOST = "revocation.vouch-protocol.com"
OFFLINE_HINT = (
    "To try the same steps without the network, run "
    "python examples/04_enterprise/04_revocation_registry.py --offline"
)
MAX_ANSWER_BYTES = 1024 * 1024


class RegistryError(Exception):
    """The live registry could not be used. The message says why, in plain words."""


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: a 3xx answer becomes an error."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


def _printable(text: str, limit: int = 200) -> str:
    return "".join(ch for ch in text if ch.isprintable())[:limit]


# =============================================================================
# The registry on the internet
# =============================================================================


class LiveRegistry:
    """The test registry at revocation.vouch-protocol.com.

    Verification takes the normal path: the issuer's key comes from its
    did:web document, the status list is fetched over HTTPS, and the
    DID-level list is read from the host's .well-known address.
    """

    def __init__(self, host: str = LIVE_HOST) -> None:
        self.host = host
        self.base = f"https://{host}"
        self._fetcher = StatusListFetcher()
        self._opener = urllib.request.build_opener(_NoRedirects())

    def _send(self, req: urllib.request.Request) -> Dict[str, Any]:
        req.add_header("Accept", "application/json")
        req.add_header("User-Agent", "vouch-protocol-example/1.0")
        url = req.full_url
        try:
            with self._opener.open(req, timeout=20) as res:
                raw = res.read(MAX_ANSWER_BYTES + 1)
        except urllib.error.HTTPError as e:
            raise RegistryError(self._http_problem(url, e)) from e
        except (urllib.error.URLError, OSError) as e:
            reason = _printable(str(getattr(e, "reason", e)))
            raise RegistryError(
                f"Could not reach {self.base} ({reason}). Check your network. {OFFLINE_HINT}"
            ) from e
        if len(raw) > MAX_ANSWER_BYTES:
            raise RegistryError(f"{url} answered with more than 1 MiB. {OFFLINE_HINT}")
        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as e:
            raise RegistryError(f"{url} did not answer with JSON. {OFFLINE_HINT}") from e
        if not isinstance(body, dict):
            raise RegistryError(f"{url} did not answer with a JSON object. {OFFLINE_HINT}")
        return body

    @staticmethod
    def _http_problem(url: str, err: urllib.error.HTTPError) -> str:
        if 300 <= err.code < 400:
            where = err.headers.get("Location") if err.headers is not None else None
            target = f" to {_printable(where)}" if where else ""
            return (
                f"{url} answered with a redirect ({err.code}{target}). This example never "
                f"follows redirects, so it stopped. {OFFLINE_HINT}"
            )
        detail = ""
        try:
            answer = json.loads(err.read(4096).decode("utf-8"))
        except (OSError, UnicodeDecodeError, ValueError):
            answer = None
        if isinstance(answer, dict) and isinstance(answer.get("error"), str):
            detail = f": {_printable(answer['error'])}"
        return f"{url} answered {err.code}{detail}. {OFFLINE_HINT}"

    def get(self, path: str) -> Dict[str, Any]:
        return self._send(urllib.request.Request(self.base + path))

    def post(self, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.base + path, data=data, method="POST")
        req.add_header("Content-Type", "application/json")
        return self._send(req)

    def verify(self, credential: Dict[str, Any], fresh: bool = False) -> Any:
        # fresh=True skips the 5-minute status list cache, so a revocation
        # made a moment ago is seen at once.
        # The test registry signs with Ed25519 alone, so this verifier says
        # it accepts that (require_post_quantum=False).
        if fresh:
            return Verifier.verify(
                credential,
                status_fetch=lambda url: self._fetcher.get(url, force_refresh=True),
                require_post_quantum=False,
            )
        return Verifier.verify(
            credential, status_fetch=self._fetcher.get, require_post_quantum=False
        )

    async def did_revoked(self, did: str) -> bool:
        try:
            return await HTTPRevocationStore(cache_ttl=0).is_revoked(did)
        except RevocationUnavailable as e:
            raise RegistryError(
                f"Could not read the DID-level revocation list at "
                f"{self.base}/.well-known/did-revocations.json ({e}). {OFFLINE_HINT}"
            ) from e


# =============================================================================
# The walk-through (the same for the live registry and the offline stand-in)
# =============================================================================


def run_flow(registry: Any) -> bool:
    """Run the three steps against `registry`. True when every answer is the expected one."""
    results: List[bool] = []

    def expect(label: str, got: Any, want: Any) -> None:
        ok = got == want
        results.append(ok)
        print(
            f"   {'ok ' if ok else 'BAD'}  {label}: {got}" + ("" if ok else f" (expected {want})")
        )

    def outcome_text(outcome: Any) -> str:
        return "valid" if outcome.valid else str(outcome.reason)

    index = registry.get("/index.json")
    print(index["notice"])
    print(f"Issuer: {index['issuer']['did']}")
    expected = {s["name"]: s["expect"] for s in index["samples"]}

    print("\n1. Ready-made credentials and the status list")
    for name in ("credential-good", "credential-revoked"):
        credential = registry.get(f"/samples/{name}.json")
        expect(name, outcome_text(registry.verify(credential)), expected[name]["verify"])

    print("\n2. Test agents and the DID-level revocation list")
    for name in ("agent-good", "agent-revoked", "agent-scheduled"):
        credential = registry.get(f"/samples/{name}.json")
        expect(f"{name} signature", outcome_text(registry.verify(credential)), "valid")
        revoked = asyncio.run(registry.did_revoked(credential["issuer"]))
        # "scheduled" is listed with an effective_from in 2030, so not yet revoked.
        expect(f"{name} DID revoked", revoked, expected[name]["didRevocation"] == "revoked")

    print("\n3. A live credential: mint, verify, revoke, verify")
    minted = registry.post("/api/credentials", {})
    credential = minted["credential"]
    index_on_list = minted["statusListIndex"]
    print(
        f"   minted {credential['id']}, index {index_on_list} of {minted['statusListCredential']}"
    )
    expect("before revoking", outcome_text(registry.verify(credential, fresh=True)), "valid")
    registry.post(urlsplit(minted["revoke"]["url"]).path, minted["revoke"]["body"])
    print("   revoked it with its revoke token")
    expect("after revoking", outcome_text(registry.verify(credential, fresh=True)), "revoked")

    passed = all(results)
    summary = "Every answer was the expected one." if passed else "Some answers were unexpected."
    print(f"\n{summary}")
    return passed


# =============================================================================
# The offline stand-in
# =============================================================================
#
# It answers the same paths as the registry with documents of the same shape,
# signed in this process with keys derived (HKDF-SHA-256, the same labels as
# the registry) from a published test seed, on the host revocation.example.
# The test seed is never the live registry's secret.

OFFLINE_HOST = "revocation.example"
OFFLINE_SEED = bytes(range(32))
NOTICE = (
    "This is a test registry. Its lists cover only the test identities on this host "
    "and never any real credential. Never trust this host or its DIDs by domain."
)
# Lists and samples start this long before the moment they stand for, so a
# verifier whose clock runs a little behind still sees them as current.
BACKDATE = timedelta(minutes=5)
SAMPLES = [
    ("credential-good", "issuer", 0, {"verify": "valid", "didRevocation": "none"}),
    ("credential-revoked", "issuer", 1, {"verify": "revoked", "didRevocation": "none"}),
    ("agent-good", "good", None, {"verify": "valid", "didRevocation": "none"}),
    ("agent-revoked", "revoked", None, {"verify": "valid", "didRevocation": "revoked"}),
    ("agent-scheduled", "scheduled", None, {"verify": "valid", "didRevocation": "scheduled"}),
]
KEY_LABELS = {
    "issuer": "vouch-revocation/issuer",
    "good": "vouch-revocation/agent/good",
    "revoked": "vouch-revocation/agent/revoked",
    "scheduled": "vouch-revocation/agent/scheduled",
}
PREISSUED_REVOKED_AT = 1767225600  # 2026-01-01T00:00:00Z
SCHEDULED_FROM = 1893456000  # 2030-01-01T00:00:00Z


def derive_seed(master: bytes, label: str) -> bytes:
    """A 32-byte Ed25519 seed for `label`, as the registry derives its keys."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"vouch-revocation-registry/v1",
        info=label.encode("utf-8"),
    ).derive(master)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class OfflineRegistry:
    """A stand-in for the test registry that runs in this process."""

    def __init__(self, seed: bytes = OFFLINE_SEED, host: str = OFFLINE_HOST) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from vouch.status.list import StatusList

        self.host = host
        self.base = f"https://{host}"
        self.did = f"did:web:{host}"
        self.keys = {
            name: Ed25519PrivateKey.from_private_bytes(derive_seed(seed, label))
            for name, label in KEY_LABELS.items()
        }
        now = datetime.now(timezone.utc).replace(microsecond=0)
        self.month_start = now.replace(day=1, hour=0, minute=0, second=0)
        self.day_start = now.replace(hour=0, minute=0, second=0)
        monday = self.day_start - timedelta(days=self.day_start.weekday())
        self.live_url = f"{self.base}/status/live/{monday.date().isoformat()}"
        self.fixed = StatusList(status_list_id=f"{self.base}/status/fixed")
        self.fixed.revoke(1)
        self.fixed.revoke(3)
        self.live = StatusList(status_list_id=self.live_url)
        self.tokens: Dict[int, str] = {}
        self.revoked_agents: List[Dict[str, Any]] = []

    # -- keys and documents ---------------------------------------------------

    def did_of(self, signer: str) -> str:
        return self.did if signer == "issuer" else f"{self.did}:agents:{signer}"

    def _multikey(self, signer: str) -> str:
        from cryptography.hazmat.primitives import serialization

        from vouch.crypto import multikey

        raw = (
            self.keys[signer]
            .public_key()
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        )
        return multikey.encode_ed25519_public(raw)

    def _did_document(self, signer: str) -> Dict[str, Any]:
        did = self.did_of(signer)
        return {
            "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
            "id": did,
            "verificationMethod": [
                {
                    "id": f"{did}#key-1",
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": self._multikey(signer),
                }
            ],
            "authentication": [f"{did}#key-1"],
            "assertionMethod": [f"{did}#key-1"],
            "service": [
                {
                    "id": f"{did}#test-registry",
                    "type": "TestRegistryIndex",
                    "serviceEndpoint": f"{self.base}/index.json",
                    "description": NOTICE,
                }
            ],
        }

    def _sign(self, document: Dict[str, Any], signer: str, created: datetime) -> Dict[str, Any]:
        from vouch.crypto import data_integrity

        proof = data_integrity.build_proof(
            document, self.keys[signer], f"{self.did_of(signer)}#key-1", created=created
        )
        return {**document, "proof": proof}

    def _signed_list(self, status_list: Any, name: str, start: datetime, end: datetime) -> Dict:
        from vouch.status.list import build_status_list_credential

        unsigned = build_status_list_credential(
            issuer_did=self.did,
            status_list=status_list,
            valid_from=start,
            valid_seconds=int((end - start).total_seconds()),
        )
        unsigned["name"] = name
        unsigned["description"] = NOTICE
        return self._sign(unsigned, "issuer", start)

    def _sample(self, name: str, signer: str, status_index: Optional[int]) -> Dict[str, Any]:
        did = self.did_of(signer)
        url = f"{self.base}/samples/{name}.json"
        credential = {
            "@context": [
                "https://www.w3.org/ns/credentials/v2",
                "https://vouch-protocol.com/contexts/v1",
            ],
            "id": url,
            "type": ["VerifiableCredential", "VouchCredential"],
            "name": f"Test sample: {name}",
            "description": NOTICE,
            "issuer": did,
            "validFrom": _iso(self.month_start - BACKDATE),
            "validUntil": _iso(self.month_start + timedelta(days=365)),
            "credentialSubject": {
                "id": did,
                "vouchVersion": "1.0",
                "intent": {"action": "test", "target": name, "resource": url},
            },
        }
        if status_index is not None:
            credential["credentialStatus"] = _status_entry(
                f"{self.base}/status/fixed", status_index
            )
        return self._sign(credential, signer, self.month_start - BACKDATE)

    def _did_revocations(self) -> Dict[str, Any]:
        records = [
            {
                "did": self.did_of("revoked"),
                "revoked_at": PREISSUED_REVOKED_AT,
                "reason": "test identity: revoked so verifiers can see a refusal",
                "revoked_by": self.did,
                "effective_from": None,
            },
            {
                "did": self.did_of("scheduled"),
                "revoked_at": PREISSUED_REVOKED_AT,
                "reason": "test identity: revocation takes effect on 2030-01-01",
                "revoked_by": self.did,
                "effective_from": SCHEDULED_FROM,
            },
        ]
        return {"notice": NOTICE, "revocations": records, "updated_at": PREISSUED_REVOKED_AT}

    # -- the registry's paths ---------------------------------------------------

    def get(self, path: str) -> Dict[str, Any]:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        if path == "/index.json":
            return {
                "name": "Vouch Protocol test revocation registry (offline stand-in)",
                "testRegistry": True,
                "notice": NOTICE,
                "trustByDomain": False,
                "host": self.host,
                "issuer": {"did": self.did, "publicKeyMultibase": self._multikey("issuer")},
                "samples": [
                    {"name": n, "url": f"{self.base}/samples/{n}.json", "expect": e}
                    for n, _, _, e in SAMPLES
                ],
            }
        if path == "/.well-known/did.json":
            return self._did_document("issuer")
        if path.startswith("/agents/") and path.endswith("/did.json"):
            name = path[len("/agents/") : -len("/did.json")]
            if name in KEY_LABELS and name != "issuer":
                return self._did_document(name)
        if path == "/.well-known/did-revocations.json":
            return self._did_revocations()
        if path == "/status/fixed":
            return self._signed_list(
                self.fixed,
                "Test status list (fixed)",
                self.day_start - BACKDATE,
                self.day_start + timedelta(days=7),
            )
        if self.base + path == self.live_url:
            start = now - BACKDATE
            return self._signed_list(
                self.live, "Test status list (live)", start, now + timedelta(hours=24)
            )
        for name, signer, status_index, _ in SAMPLES:
            if path == f"/samples/{name}.json":
                return self._sample(name, signer, status_index)
        raise KeyError(f"404 {path}")

    def post(self, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
        now = datetime.now(timezone.utc).replace(microsecond=0)
        if path == "/api/credentials":
            index = secrets.randbelow(self.live.length)
            while index in self.tokens:
                index = secrets.randbelow(self.live.length)
            token = secrets.token_urlsafe(16)
            self.tokens[index] = hashlib.sha256(token.encode()).hexdigest()
            start = now - BACKDATE
            credential = {
                "@context": [
                    "https://www.w3.org/ns/credentials/v2",
                    "https://vouch-protocol.com/contexts/v1",
                ],
                "id": f"urn:uuid:{uuid.uuid4()}",
                "type": ["VerifiableCredential", "VouchCredential"],
                "name": "Test live credential",
                "description": NOTICE,
                "issuer": self.did,
                "validFrom": _iso(start),
                "validUntil": _iso(now + timedelta(hours=72)),
                "credentialSubject": {
                    "id": self.did,
                    "vouchVersion": "1.0",
                    "intent": {
                        "action": "test",
                        "target": "live-credential",
                        "resource": f"{self.base}/api/credentials",
                    },
                },
                "credentialStatus": _status_entry(self.live_url, index),
            }
            revoke = {
                "statusListCredential": self.live_url,
                "statusListIndex": str(index),
                "revokeToken": token,
            }
            return {
                "notice": NOTICE,
                "credential": self._sign(credential, "issuer", start),
                "statusListCredential": self.live_url,
                "statusListIndex": str(index),
                "revokeToken": token,
                "revoke": {
                    "method": "POST",
                    "url": f"{self.base}/api/credentials/revoke",
                    "body": revoke,
                },
            }
        if path == "/api/credentials/revoke":
            index = int(body["statusListIndex"])
            stored = self.tokens.get(index, "")
            offered = hashlib.sha256(str(body.get("revokeToken", "")).encode()).hexdigest()
            if body.get("statusListCredential") != self.live_url or not hmac.compare_digest(
                stored, offered
            ):
                raise PermissionError("403 the revoke token does not match this credential")
            self.live.revoke(index)
            return {"notice": NOTICE, "revoked": True}
        raise KeyError(f"404 {path}")

    # -- verification, with no network --------------------------------------------

    def _key_for(self, did: str) -> Any:
        from vouch.did.web import DIDDocument

        path = (
            "/.well-known/did.json"
            if did == self.did
            else f"/agents/{did.rsplit(':', 1)[1]}/did.json"
        )
        return DIDDocument.from_json(self.get(path)).get_ed25519_public_key(f"{did}#key-1")

    def _fetch_list(self, url: str) -> Dict[str, Any]:
        if not url.startswith(self.base + "/"):
            raise KeyError(f"not on this host: {url}")
        return self.get(url[len(self.base) :])

    def _transport(self, url: str, timeout: float, max_bytes: int) -> Optional[bytes]:
        if url == f"{self.base}/.well-known/did-revocations.json":
            return json.dumps(self._did_revocations()).encode("utf-8")
        return None  # 404: the host publishes no list

    def verify(self, credential: Dict[str, Any], fresh: bool = False) -> Any:
        return Verifier.verify(
            credential,
            key_resolver=self._key_for,
            status_fetch=self._fetch_list,
            allow_did_resolution=False,
            require_post_quantum=False,  # the registry signs with Ed25519 alone
        )

    async def did_revoked(self, did: str) -> bool:
        return await HTTPRevocationStore(cache_ttl=0, transport=self._transport).is_revoked(did)


def _status_entry(list_url: str, index: int) -> Dict[str, Any]:
    from vouch.status.list import build_status_list_entry

    return build_status_list_entry(status_list_credential=list_url, status_list_index=index)


# =============================================================================
# Entry point
# =============================================================================


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Try revocation against a live test registry.")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="run against an in-process stand-in instead of the live host",
    )
    parser.add_argument("--host", default=LIVE_HOST, help=f"registry host (default {LIVE_HOST})")
    args = parser.parse_args(argv)
    registry = OfflineRegistry() if args.offline else LiveRegistry(args.host)
    print(f"Revocation registry: {'offline stand-in' if args.offline else registry.base}\n")
    try:
        return 0 if run_flow(registry) else 1
    except RegistryError as e:
        print(f"\n{e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
