"""vouch-a2a is retired.

Its code now ships in the main package: install ``vouch-protocol[a2a]``
and import from vouch.integrations.a2a (signing) and vouch.guard.a2a (checking). This last release contains no code.
"""

raise ImportError(
    'vouch-a2a is retired: pip install "vouch-protocol[a2a]" and import from '
    "vouch.integrations.a2a (signing) and vouch.guard.a2a (checking)"
)
