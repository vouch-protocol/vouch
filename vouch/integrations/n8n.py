"""
Vouch Protocol n8n Integration.

Provides helper code for using Vouch in n8n Python Code Nodes.
"""

import hashlib
import json
import os
from typing import Any, Dict

from vouch import Signer
from vouch._corecall import exact_canonical_text
from vouch._operator_grant import signer_grant


def _item_intent(item_data: Any) -> Dict[str, str]:
    """A valid intent for one workflow item: the action, a target, and a
    resource that names the item by the SHA-256 of its canonical JSON.

    Raises:
      ValueError: the item holds a whole number outside the 64-bit range
        (JSON keeps only the nearest double of it, so two items would share
        one credential: write such an amount as text).
      TypeError: the item has no JSON form.
    """
    digest = hashlib.sha256(exact_canonical_text(item_data).encode("utf-8")).hexdigest()
    return {
        "action": "n8n_workflow",
        "target": "n8n",
        "resource": f"n8n:item:sha256:{digest}",
    }


class N8NHelper:
    """Helper for generating n8n-compatible Python code blocks."""

    @staticmethod
    def get_code_node_snippet() -> str:
        """Returns the Python code for n8n Code Node."""
        return """
# n8n Python Code Node for Vouch Identity
# ----------------------------------------
# Prerequisite: Set EXTERNAL_PYTHON_PACKAGES=vouch-protocol in n8n env
# Also set VOUCH_KEY (the private JWK or a key file). VOUCH_DID is optional:
# without it, the DID comes from the key.

from vouch.integrations.n8n import N8NHelper

# Sign every item in the workflow. With no key, this stops and says why.
for item in _input.all():
    # The credential names the item by the hash of its exact data. Write a
    # very large whole number, such as an amount in wei, as text.
    # It is the JSON string a Vouch-Credential header carries.
    item.json['vouch_token'] = N8NHelper.sign_workflow_item(item.json)

return _input.all()
"""

    @staticmethod
    def sign_workflow_item(item_data: Dict[str, Any]) -> str:
        """
        Sign a workflow item.

        The intent names the item by the SHA-256 of its canonical JSON, so the
        credential is bound to that data.

        Args:
            item_data: The workflow item data.

        Returns:
            The signed credential as a JSON string (what a ``Vouch-Credential``
            header carries).

        Raises:
            RuntimeError: ``VOUCH_KEY`` names no key.
            ValueError: the key or the item data cannot be used to sign.
        """
        from vouch.integrations._common import _key_from_env

        try:
            private_key, did = _key_from_env(os.getenv("VOUCH_DID"))
        except OSError as e:
            raise RuntimeError(str(e).splitlines()[0]) from None
        if not private_key:
            raise RuntimeError("VOUCH_KEY not set")

        try:
            signer = Signer(private_key=private_key, did=did)
            credential = signer_grant(signer).sign(signer, _item_intent(item_data))
        except Exception as e:
            raise ValueError(f"could not sign the workflow item: {type(e).__name__}: {e}") from e
        return json.dumps(credential)
