"""
Shared utilities for Vouch integrations.

Provides a single `load_signer()` entry-point so every integration
presents the same helpful error when credentials are missing.
"""

import os
from typing import Optional

from vouch import Signer

_MISSING_ENV_HELP = """\
Vouch identity not configured.

Set the following environment variables:

  export VOUCH_DID='did:web:your-agent.example.com'
  export VOUCH_KEY='{"kty":"OKP","crv":"Ed25519",...}'   (or a key file path)

To generate a new identity from Python:

  from vouch.keys import generate_identity

  identity = generate_identity(domain="your-agent.example.com")
  print(f"export VOUCH_DID='{identity.did}'")
  print(f"export VOUCH_KEY='{identity.private_key_jwk}'")

Or use the CLI:

  vouch init --domain your-agent.example.com --env

See https://vouch-protocol.org/ for more details.
"""


def load_signer(
    private_key: Optional[str] = None,
    did: Optional[str] = None,
) -> Signer:
    """Return a Signer, resolving credentials from args or environment.

    Args:
        private_key: JWK JSON string. If ``None``, reads ``VOUCH_KEY`` (a key
            inline or a key file; see :mod:`vouch.keys.source`).
        did: Agent DID. If ``None``, reads ``VOUCH_DID``, else the DID the key
            file names, else the key's did:key.

    Returns:
        A configured :class:`vouch.Signer`.

    Raises:
        OSError: When no key is given or named by ``VOUCH_KEY``, and
            not provided as an argument. The error message includes
            step-by-step setup instructions.
    """
    resolved_key, resolved_did = private_key, did or os.getenv("VOUCH_DID")
    if not resolved_key:
        resolved_key, resolved_did = _key_from_env(resolved_did)
    if not resolved_key or not resolved_did:
        raise OSError(_MISSING_ENV_HELP)

    return Signer(private_key=resolved_key, did=resolved_did)


def _key_from_env(did: Optional[str]):
    """The private key and DID ``VOUCH_KEY`` names (inline or a file), or
    ``(None, did)``."""
    from vouch.keys.source import KeySourceError, did_key_for, key_spec, load_private_key
    from vouch.keys import passphrase_from_env

    try:
        spec = key_spec()
        if spec is None or spec.kind not in ("inline", "file", "keyring"):
            return None, did
        key, file_did = load_private_key(spec, passphrase_from_env())
        return key, did or file_did or did_key_for(key, spec)
    except KeySourceError as e:
        raise OSError(f"{e}\n\n{_MISSING_ENV_HELP}") from None
