"""vouch-crewai is retired.

Its code now ships in the main package: install ``vouch-protocol[crewai]``
and import from vouch.integrations.crewai. This last release contains no code.
"""

raise ImportError(
    'vouch-crewai is retired: pip install "vouch-protocol[crewai]" and import from '
    "vouch.integrations.crewai"
)
