"""
Vouch Protocol n8n Integration.

Provides helper code for using Vouch in n8n Python Code Nodes.
"""

import hashlib
import json
import os
from typing import Any, Dict

from vouch import Signer
from vouch._operator_grant import signer_grant
from vouch.crypto import jcs


def _item_intent(item_data: Any) -> Dict[str, str]:
    """A valid intent for one workflow item: the action, a target, and a
    resource that names the item by the SHA-256 of its canonical JSON."""
    digest = hashlib.sha256(jcs.canonicalize(item_data)).hexdigest()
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
# Also set VOUCH_KEY (the private JWK) and VOUCH_DID environment variables

from vouch import Signer, jcs, sign_intent
import hashlib
import json
import os

# 1. CONFIG: Get Identity from Environment Variables
private_key = os.environ.get('VOUCH_KEY')
did = os.environ.get('VOUCH_DID')

if not private_key or not did:
    raise ValueError("VOUCH_KEY and VOUCH_DID must be set")

signer = Signer(private_key=private_key, did=did)

# 2. PROCESS: Sign every item in the workflow
for item in _input.all():
    # The intent names the item by the hash of its data
    digest = hashlib.sha256(jcs.canonicalize(item.json)).hexdigest()
    credential = sign_intent(
        "n8n_workflow",
        target="n8n",
        resource=f"n8n:item:sha256:{digest}",
        signer=signer,
    )

    # The signed credential, as the JSON string a Vouch-Credential header carries
    item.json['vouch_token'] = json.dumps(credential)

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
