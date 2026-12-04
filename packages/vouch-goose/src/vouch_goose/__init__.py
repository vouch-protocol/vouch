"""vouch-goose is retired.

Its code now ships in the main package: install ``vouch-protocol[goose]``
and import from vouch.integrations.goose. This last release contains no code.
"""

raise ImportError(
    'vouch-goose is retired: pip install "vouch-protocol[goose]" and import from '
    "vouch.integrations.goose"
)
