# vouch-mcp-signer: your verification checklist (do this before publishing)

Nothing here has been published. Run these steps yourself, confirm each, then
you decide whether to publish to PyPI and submit to `modelcontextprotocol/servers`.

## 1. Clean install in a throwaway venv

```bash
python -m venv /tmp/vouch-mcp-signer-test && source /tmp/vouch-mcp-signer-test/bin/activate
pip install -e packages/vouch-mcp-signer        # pulls vouch-protocol[mcp-signer]
```

Expect: install succeeds, `vouch-mcp-signer` is on PATH (`which vouch-mcp-signer`).

## 2. Run the smoke tests

```bash
pip install pytest
pytest tests/test_integration_mcp_smoke.py tests/test_integration_mcp_tools.py -q
```

Expect: all pass. They check that the MCP server has its tools registered
(`sign`, `create_session`, `get_identity`, `create_authority_state`, and the rest),
that the issued credential is `eddsa-jcs-2022` and verifies, and that each tool's
body returns the verdict it should.

## 3. Build the distribution

```bash
pip install build
python -m build packages/vouch-mcp-signer
```

Expect: a wheel and sdist in `packages/vouch-mcp-signer/dist/`. The package holds no
code of its own: confirm the wheel only carries metadata and the `vouch-protocol[mcp-signer]`
dependency (`unzip -l dist/*.whl`).

## 4. End-to-end with a real MCP client (optional but recommended)

```bash
vouch init -y
vouch policy init                      # then add rules for the DID `vouch whoami` prints
vouch policy check
```

Register the `vouch-mcp-signer` command as an stdio server in Claude Desktop or Cursor,
with `--policy /path/to/vouch-policy.json` in its `args`. Confirm the tools appear and
that `sign` returns a credential for an action the policy's rules allow.

## 5. Only after all of the above

- [ ] Publish to PyPI under your account.
- [ ] Open the PR to `modelcontextprotocol/servers` adding the `vouch` entry.
- [ ] List it in the official MCP server registry.

Naming note: the main `vouch-protocol` package also installs a `vouch-mcp-signer`
console script when you install the `mcp-signer` extra, pointing at the same entry
point. Installing both into one environment is fine: they are the same program.
