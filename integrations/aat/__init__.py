"""AAT <-> Vouch Protocol interop adapter.

Supports both:

1. **IETF AAT -02 (JWS profile)** in :mod:`integrations.aat.aat_jws` (no
   ``tenuo`` dependency required): independent Section 8 verification, offline
   derivation, Proof-of-Possession signing, and bridging into Vouch Protocol
   job cards, shared counters, and signed credentials.
2. **Legacy CBOR / Tenuo adapter** in :mod:`integrations.aat.aat_chain` and
   :mod:`integrations.aat.aat_to_shield` (loaded lazily so importing the AAT -02
   JWS modules works without installing ``tenuo``).

See ``README.md`` and ``DESIGN.md`` for details.
"""

from __future__ import annotations

import importlib
from typing import Any

from .aat_jws import (
    AAT_AUTH_DETAIL_TYPE,
    AAT_POP_TYP,
    AAT_SPEC,
    AAT_TYP,
    DEFAULT_ALLOWED_ALGS,
    DEFAULT_MAX_CHAIN_SIZE,
    DEFAULT_MAX_CONSTRAINT_DEPTH,
    DEFAULT_MAX_DELEGATION_DEPTH,
    DEFAULT_MAX_IAT_SKEW,
    DEFAULT_MAX_POP_JTIS,
    DEFAULT_MAX_POP_JTIS_PER_HOLDER,
    DEFAULT_MAX_POP_JTIS_PER_TREE,
    DEFAULT_MAX_TOKEN_LIFETIME,
    DEFAULT_MAX_TOKEN_SIZE,
    DEFAULT_POP_WINDOW,
    JWK_THUMBPRINT_URI_PREFIX,
    MAX_JSON_DEPTH,
    AatJwsResult,
    PopReplayStore,
    JsonNumber,
    TrustAnchor,
    VerificationParams,
    VerificationPolicy,
    VerifiedJwsToken,
    derive_token,
    ed25519_public_jwk,
    is_admissible_number,
    jwk_thumbprint,
    jwk_thumbprint_uri,
    mint_root_token,
    parse_strict_json,
    sign_pop_jwt,
    verify_presentation,
    verify_root_token,
)


_LAZY = {
    # The bridge to the Vouch Protocol guard, loaded only when it is used
    "AatVouchBridge": "integrations.aat.aat_jws_bridge",
    "BridgeDecision": "integrations.aat.aat_jws_bridge",
    # Legacy Tenuo CBOR adapter (optional `tenuo` dependency)
    "AatBadSignature": "integrations.aat.aat_chain",
    "AatBrokenChain": "integrations.aat.aat_chain",
    "AatError": "integrations.aat.aat_chain",
    "AatExpired": "integrations.aat.aat_chain",
    "AatMalformedChain": "integrations.aat.aat_chain",
    "AatPopMismatch": "integrations.aat.aat_chain",
    "AatUntrustedRoot": "integrations.aat.aat_chain",
    "AatWidenedScope": "integrations.aat.aat_chain",
    "ChainDocument": "integrations.aat.aat_chain",
    "VerifiedChain": "integrations.aat.aat_chain",
    "load_chain_document": "integrations.aat.aat_chain",
    "verify_chain": "integrations.aat.aat_chain",
    "verify_chain_file": "integrations.aat.aat_chain",
    "AatDecision": "integrations.aat.aat_to_shield",
    "AatGate": "integrations.aat.aat_to_shield",
    "ShieldRules": "integrations.aat.aat_to_shield",
    "leaf_to_shield_rules": "integrations.aat.aat_to_shield",
    # Credential linking (supports both VerifiedJwsToken chains and VerifiedChain)
    "AAT_LINK_KEY": "integrations.aat.credential_link",
    "attach_aat_link": "integrations.aat.credential_link",
    "build_aat_link": "integrations.aat.credential_link",
    "extract_aat_link": "integrations.aat.credential_link",
    "sign_with_aat_link": "integrations.aat.credential_link",
}

__all__ = sorted(
    [
        "AAT_AUTH_DETAIL_TYPE",
        "AAT_POP_TYP",
        "AAT_SPEC",
        "AAT_TYP",
        "AatVouchBridge",
        "BridgeDecision",
        "DEFAULT_ALLOWED_ALGS",
        "DEFAULT_MAX_CHAIN_SIZE",
        "DEFAULT_MAX_CONSTRAINT_DEPTH",
        "DEFAULT_MAX_DELEGATION_DEPTH",
        "DEFAULT_MAX_IAT_SKEW",
        "DEFAULT_MAX_POP_JTIS",
        "DEFAULT_MAX_POP_JTIS_PER_HOLDER",
        "DEFAULT_MAX_POP_JTIS_PER_TREE",
        "DEFAULT_MAX_TOKEN_LIFETIME",
        "DEFAULT_MAX_TOKEN_SIZE",
        "DEFAULT_POP_WINDOW",
        "JWK_THUMBPRINT_URI_PREFIX",
        "MAX_JSON_DEPTH",
        "AatJwsResult",
        "PopReplayStore",
        "JsonNumber",
        "TrustAnchor",
        "VerificationParams",
        "VerificationPolicy",
        "VerifiedJwsToken",
        "derive_token",
        "ed25519_public_jwk",
        "is_admissible_number",
        "jwk_thumbprint",
        "jwk_thumbprint_uri",
        "mint_root_token",
        "parse_strict_json",
        "sign_pop_jwt",
        "verify_presentation",
        "verify_root_token",
        *_LAZY,
    ]
)


def __getattr__(name: str) -> Any:
    module_name = _LAZY.get(name)
    if module_name is None:
        raise AttributeError(f"module 'integrations.aat' has no attribute {name!r}")
    value = getattr(importlib.import_module(module_name), name)
    globals()[name] = value
    return value
