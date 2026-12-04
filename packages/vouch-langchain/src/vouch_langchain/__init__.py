"""vouch-langchain is retired.

Its code now ships in the main package: install ``vouch-protocol[langchain]``
and import from vouch.integrations.langchain. This last release contains no code.
"""

raise ImportError(
    'vouch-langchain is retired: pip install "vouch-protocol[langchain]" and import from '
    "vouch.integrations.langchain"
)
