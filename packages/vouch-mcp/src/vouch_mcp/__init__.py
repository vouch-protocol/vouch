"""vouch-mcp is renamed vouch-mcp-signer.

Install ``vouch-mcp-signer`` and run ``vouch-mcp-signer --policy
vouch-policy.json``; the server is ``vouch.servers.mcp_signer``. This last
release contains no code.
"""

raise ImportError(
    "vouch-mcp is renamed: pip install vouch-mcp-signer; the server is vouch.servers.mcp_signer"
)
