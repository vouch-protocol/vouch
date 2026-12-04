"""vouch-openai is retired.

Its code now ships in the main package: install ``vouch-protocol[openai]``
and import from vouch.integrations.openai (signing) and vouch.guard.openai (checking). This last release contains no code.
"""

raise ImportError(
    'vouch-openai is retired: pip install "vouch-protocol[openai]" and import from '
    "vouch.integrations.openai (signing) and vouch.guard.openai (checking)"
)
