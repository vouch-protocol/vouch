"""
Resolve a DID to its DID document: did:key, did:web and did:webvh.

``resolve_did`` is the one entry point. A did:key document is built from the
key in the identifier, with no network. A did:web document is fetched through
:mod:`vouch.net.ssrf` (https only, public addresses, no redirects, size and
time caps). A did:webvh log is fetched the same way and checked in full, and
the document of its latest version is returned.
"""

from __future__ import annotations

from typing import Any, Optional

from vouch.did.web import DIDDocument

__all__ = ["resolve_did"]


def _did_key_document(did: str) -> DIDDocument:
    from vouch.did.key import DID_KEY_PREFIX, ed25519_public_from_did_key

    bare = did.split("#", 1)[0]
    ed25519_public_from_did_key(bare)  # strict decode; raises ValueError
    multibase = bare[len(DID_KEY_PREFIX) :]
    method_id = f"{bare}#{multibase}"
    return DIDDocument.from_json(
        {
            "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
            "id": bare,
            "verificationMethod": [
                {
                    "id": method_id,
                    "type": "Multikey",
                    "controller": bare,
                    "publicKeyMultibase": multibase,
                }
            ],
            "authentication": [method_id],
            "assertionMethod": [method_id],
        }
    )


def resolve_did(
    did: str,
    *,
    timeout: float = 10.0,
    did_webvh_record: Optional[Any] = None,
) -> DIDDocument:
    """Resolve ``did`` to its DID document.

    Args:
      did: a did:key, did:web or did:webvh DID (a fragment is ignored).
      timeout: the most seconds a fetch may take.
      did_webvh_record: for did:webvh, the record of the highest version seen
        of each DID (see :mod:`vouch.did.webvh`); by default the module's own.

    Raises:
      ValueError: the DID is malformed or uses another method.
      vouch.did.web.DIDWebFetchError: a did:web document could not be fetched.
      vouch.did.webvh.DIDWebVHError: a did:webvh log could not be fetched or
        did not verify.

    Example:
      ```python
      from vouch import AgentIdentity, resolve_did

      agent = AgentIdentity(persist=False)  # a did:key resolves offline
      document = resolve_did(agent.did)
      print(document.id == agent.did)  # True
      ```
    """
    if not isinstance(did, str):
        raise ValueError("a DID must be a string")
    bare = did.split("#", 1)[0]
    if bare.startswith("did:key:"):
        return _did_key_document(bare)
    if bare.startswith("did:webvh:"):
        from vouch.did.webvh import resolve_did_webvh_sync

        options = {} if did_webvh_record is None else {"record": did_webvh_record}
        return resolve_did_webvh_sync(bare, timeout=timeout, **options).document
    if bare.startswith("did:web:"):
        from vouch.did.web import resolve_did_web_sync

        return resolve_did_web_sync(bare, timeout=timeout)
    raise ValueError("unsupported DID method: only did:key, did:web and did:webvh resolve")
