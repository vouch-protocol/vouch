"""vouch-safetensors is retired.

Its code now ships in the main package: install ``vouch-protocol[safetensors]``
and import from vouch.integrations.safetensors. This last release contains no code.
"""

raise ImportError(
    'vouch-safetensors is retired: pip install "vouch-protocol[safetensors]" and import from '
    "vouch.integrations.safetensors"
)
