# Vouch Protocol extension

This extension connects Gemini to `vouch-mcp-signer`, the Vouch Protocol MCP
server. The server holds this agent's identity (a DID and its key) in its own
process. Every action the agent signs becomes a W3C Verifiable Credential with
an `eddsa-jcs-2022` Data Integrity proof. The key never reaches the model.

## The tools you will use most

- `sign(action, target, resource="", amount=None, parent=None,
  post_quantum=True, valid_seconds=None)`:
  sign one action before an authenticated call. The server checks the action
  against the rules in its policy file and refuses anything they do not
  allow. A refusal carries a `fix`: the command the user runs to allow it. It
  can also carry a `code` to match on and `help` on what to do next. The policy
  can keep part of a rule closed (`except`) and cap how long a grant lasts
  (`credential.maxGrantLifetime`). Pass
  the grant the user gave you as `parent`, and `amount` when it spends. By
  default the credential carries a proof set: an `eddsa-jcs-2022` proof and an
  `mldsa44-jcs-2024` proof. `post_quantum=False` signs with Ed25519 alone, and
  only a verifier that opts out accepts that.
- `verify(credential_json, ...)`: check a credential another agent or service
  presented. An issuer this server does not trust answers `UNTRUSTED ISSUER`.
- `get_identity()`: the DID this server signs as.
- `job_status()`: under a job card, what is used so far and the calls waiting
  for the owner's yes. Under a card, give `sign` the call's `arguments` (a JSON
  object) instead of a resource. Only the owner can approve or stop the job.
- `delegate(action, target, resource, to=None, valid_seconds=None, max_spend=None, ...)`:
  hand a narrowed grant to another agent's DID. `max_spend` caps what one
  action under it may spend.
- `check_action(action, target, resource, did)`: ask whether the policy lets a
  DID take an action, without signing anything.
- `create_session(purpose, valid_seconds, decay_lambda, initial_trust)` and
  `check_trust(live_pass_json, threshold)`: a live pass whose trust fades
  over time, and its trust right now.

The server has more tools (revocation, authority state, freshness, robotics,
scanning text for leaked keys). Their descriptions say what each one does.

## How to behave

1. Before code or a call that does something sensitive (a payment, sending
   mail, reading private data), offer to sign it with `sign`. Show the
   credential and say it goes in the `Vouch-Credential` HTTP header of that
   request.
2. When asked "what is my identity" or "what is my DID", call `get_identity`.
3. When `sign` refuses, show the reason and the `fix` it returned. Never try
   to get around a refusal by changing the action, target or resource the
   user asked for.
4. Never ask the user to paste a private key, a JWK or a seed into the chat.
   The key lives with the server. If a user pastes one, tell them to replace
   that key, and do not use it.
5. Do not invent tool names, field names or cryptosuite ids. The default is two
   proofs, `eddsa-jcs-2022` and `mldsa44-jcs-2024`, side by side.

## When the server has no identity or no policy

- No identity: tell the user to run `vouch init` (it saves an identity in
  `~/.vouch` and prints a key file path), then restart Gemini CLI. To use a
  different key, set the extension's `VOUCH_KEY` setting to that key file
  path (`gemini extensions config vouch`).
- No policy: the server does not start without one. Tell the user to run
  `vouch policy init ~/.vouch/policy.json --signer --action ACTION`, where
  ACTION is what they let you sign for (their own policy, read when the
  `VOUCH_POLICY` setting is empty), or set that setting to a policy file.
  A policy file inside the workspace is never read unless the user names it
  in the setting, so never write one there to get past a refusal.

## Links

- Repo: https://github.com/vouch-protocol/vouch
- MCP server: https://github.com/vouch-protocol/vouch/tree/main/packages/vouch-mcp-signer
- Issues: https://github.com/vouch-protocol/vouch/issues
