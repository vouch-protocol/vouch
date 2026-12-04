"""vouch-langgraph is retired.

Its code now ships in the main package: install ``vouch-protocol[langgraph]``
and import from vouch.integrations.langgraph. This last release contains no code.
"""

raise ImportError(
    'vouch-langgraph is retired: pip install "vouch-protocol[langgraph]" and import from '
    "vouch.integrations.langgraph"
)
