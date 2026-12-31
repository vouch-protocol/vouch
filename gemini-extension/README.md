# Vouch Protocol for Gemini CLI and Antigravity CLI

One folder that installs in both Google terminal agents:

- [Gemini CLI](https://github.com/google-gemini/gemini-cli) (enterprise Gemini
  Code Assist), as an extension: `gemini-extension.json`, `GEMINI.md` and
  `commands/`.
- [Antigravity CLI](https://antigravity.google/product/antigravity-cli)
  (`agy`), as a plugin: `plugin.json`, `mcp_config.json`, `rules/` and
  `skills/`.

Both connect the agent to `vouch-mcp-signer`, the Vouch Protocol MCP server. Gemini
can then sign each action its agent takes as a W3C Verifiable Credential,
check credentials other agents present, and hand out narrowed grants.

The signing key stays in the server's own process. The model only ever sees
the signed credentials.

## Files

| File | Read by | What it is |
|---|---|---|
| `gemini-extension.json` | Gemini CLI | The manifest. It starts `vouch-mcp-signer`, passes it the settings below, and names the context file. |
| `GEMINI.md` | Gemini CLI | What the model reads about the tools and how to use them safely. |
| `commands/vouch/*.toml` | Gemini CLI | The slash commands `/vouch:identity`, `/vouch:sign` and `/vouch:session`. |
| `plugin.json` | Antigravity CLI | The plugin manifest. |
| `mcp_config.json` | Antigravity CLI | Starts `vouch-mcp-signer` and declares the three settings it asks for. |
| `rules/vouch-protocol.md` | Antigravity CLI | The same guidance as `GEMINI.md`, loaded as an always-on rule. |
| `skills/*/SKILL.md` | Antigravity CLI | The three commands as skills. |

## Before you install

```bash
pip install vouch-mcp-signer   # the MCP server, with vouch-protocol
vouch init -y                  # saves an identity in ~/.vouch and prints its key file
vouch policy init ~/.vouch/policy.json --signer --action send_email   # what this agent may sign
```

The server will not start without a policy file. With the policy setting
left empty it reads your own policy, `policy.json` in the Vouch Protocol
folder (`~/.vouch` by default). A `vouch-policy.json` inside the workspace is
never read unless you name it in the setting, because a cloned repository
could carry one. List every action the agent may sign: `--action
send_email,read_calendar`. While you try things out, `"signing": {"allowAnyAction": true}` lets it sign
anything. `vouch policy check` prints every problem in a file.

## Install in Antigravity CLI

```bash
# from a checkout of the repository:
agy plugin install /path/to/vouch/gemini-extension
agy plugin enable vouch
```

The plugin installs turned off, because it asks for three values. `agy plugin
enable vouch` (or `/plugin` in the CLI) asks for them:

| Setting | Variable | What it is |
|---|---|---|
| Policy file | `VOUCH_POLICY` | Full path to `vouch-policy.json`. |
| Signing key file | `VOUCH_KEY` | Full path to the key file `vouch init` printed. A path, never the key itself. |
| Agent DID | `VOUCH_DID` | The DID to sign as (`vouch whoami`). |

Antigravity CLI keeps no keychain setting for a plugin, so the plugin asks for
no passphrase. Use an identity saved without one, or a key file only you can
read (`vouch init` writes it that way). If you already use the Gemini CLI
extension, `agy plugin import gemini` converts it, but install this plugin
instead: it carries the Antigravity form of every file.

## Install in Gemini CLI

From a checkout:

```bash
gemini extensions install /path/to/vouch/gemini-extension
```

Or from the repository:

```bash
gemini extensions install https://github.com/vouch-protocol/vouch --path gemini-extension
```

Gemini CLI asks for the settings below at install. Each one can stay empty.
Change them later with `gemini extensions config vouch`.

| Setting | Variable | What it is |
|---|---|---|
| Signing key | `VOUCH_KEY` | Where the key is: a key file path (the one `vouch init` prints) or `ephemeral` for a throwaway key. Empty: the identity `vouch init` saved. Kept in the system keychain. |
| Key passphrase | `VOUCH_KEY_PASSPHRASE` | Unlocks a saved identity that has a passphrase. Kept in the system keychain. |
| Agent DID | `VOUCH_DID` | Which saved identity to sign as, when there is more than one. |
| Policy file | `VOUCH_POLICY` | The policy file. Empty: your own `policy.json` in the Vouch Protocol folder. A policy file in the workspace is never read unless you name it here. |
| Vouch Protocol folder | `VOUCH_DIR` | The folder that holds saved identities. Empty: `~/.vouch`. |

Then start Gemini CLI and check that the extension loaded:

```bash
gemini extensions list
```

## Use

```text
/vouch:identity                             # the DID the agent signs as
/vouch:sign read the calendar at calendar.example.com
/vouch:session calendar_access              # a live pass for a longer task
```

Or ask in plain words, for example "sign my request to read the calendar
before we call the API". A signed credential goes in the `Vouch-Credential`
HTTP header of the request it covers.

## Tools

These come from `vouch-mcp-signer` (source: `vouch/servers/mcp_signer.py`).
Every tool that signs checks the request against the rules in the policy
file first, and refuses what they do not allow.

| Tool | What it does |
|---|---|
| `sign` | Sign one action (action, target, resource). The credential carries a proof set by default: an `eddsa-jcs-2022` proof and an `mldsa44-jcs-2024` proof. `post_quantum=False` signs with Ed25519 alone. Under a job card, give the call's `arguments` instead of a resource; a call the card does not allow is refused before it is signed. |
| `verify` | Check a credential another agent or service presented. An issuer this server does not trust answers `UNTRUSTED ISSUER`. |
| `get_identity` | The DID this server signs as. |
| `job_status` | The job card this server signs under: what is used so far, its helpers, and the calls waiting for the owner's yes. |
| `delegate` | Issue a narrowed grant to another agent's DID, or pass on a grant this identity holds. |
| `check_action` | Whether the policy lets a DID take one action. Answers `ALLOW` or `DENY`. |
| `check_action_aat` | Whether an AAT delegation chain allows a tool call (needs `--aat-chain` and `--aat-root-key`). |
| `create_session` | A live pass whose trust fades over time. |
| `check_trust` | A live pass's trust right now, against a threshold. |
| `check_revocation` | Whether a credential, a grant or a whole grant chain was taken back: `ACTIVE`, `REVOKED`, `SUSPENDED` and so on. |
| `evaluate_freshness` | Whether a last-synced revocation snapshot is fresh enough for an action's tier. |
| `check_intent_freshness` | Whether a reasoned action's seal is fresh enough for its tier. |
| `create_authority_state` | Publish this authority's state (epoch and status) as a signed credential. |
| `verify_authority_state` | Check an authority state another authority published. |
| `check_authority_freshness` | Refuse a live pass minted under an older authority epoch. |
| `disclose_ai_origin` | Sign a statement that this agent produced a piece of content. |
| `verify_disconnected_edge` | Check a disconnected-edge credential (freshness token, presence, custody and the rest). |
| `scan` | Look through text for leaked private keys and seeds. |
| `decode_did` | Say which algorithm a `did:key` or Multikey uses. |
| `reputation` | A reputation score from a history of outcomes. |
| `attribute` | Who wrote what, from a signed attribution manifest. |
| `robot_check_action` | Check a robot's physical action against its capability scope. |
| `robot_check_conformance` | Check a robot's credentials against a regulatory profile. |
| `robot_verify_conformance_attestation` | Check a signed robot conformance attestation. |
| `robot_verify_credential` | Check a robot credential, classical or post-quantum. |
| `pacing_check_advancement` | Check that a step up in capability waited the set time. |
| `pacing_verify_threshold` | Check an opened safety threshold against the operator's signed commitment. |
| `pacing_verify_oversight` | Check the signed reviews behind a step, and that there are enough of them for its machine work. |

The full argument lists are in the
[vouch-mcp-signer README](../packages/vouch-mcp-signer/README.md).

## Updating

When the MCP server's tools change:

1. Raise `version` in `gemini-extension.json`.
2. Bring the tool table here and the tool notes in `GEMINI.md` in line with
   `vouch/servers/mcp_signer.py`.
3. Keep `rules/vouch-protocol.md` and `skills/*/SKILL.md` in line with `GEMINI.md`
   and `commands/`, and raise `version` in `plugin.json` too.
4. Run `gemini extensions update vouch` (Gemini CLI) or reinstall the plugin
   (Antigravity CLI).

## Links

- Gemini CLI: https://github.com/google-gemini/gemini-cli
- MCP server: ../packages/vouch-mcp-signer/README.md
- Repo: https://github.com/vouch-protocol/vouch
