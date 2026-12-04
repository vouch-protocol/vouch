---
name: vouch-sign
description: Sign one agent action as a Vouch Protocol credential with the sign tool, before an authenticated call. Use when the user asks to sign, authorize or vouch for an action or request.
---

The user wants to sign an action with Vouch Protocol.

Steps:
1. Work out the action (for example `read`, `send_email`), the target (the
   service or URL) and the resource (the exact object, for example
   `calendar:today`). If the action or the target is missing, ask for it and
   stop.
2. Call the `sign` tool with `action`, `target` and, when the user named one,
   `resource`.
3. Show the returned credential and say it goes in the `Vouch-Credential`
   HTTP header of that request.
4. If the tool refuses, show the reason and the `fix` it returned (a minimal
   rules file for the policy). Do not change the action to get past it.
5. If the tool says no identity is configured, tell the user to run
   `vouch init` and give the key file path it prints as the signing key file in the
   plugin's settings. Do not ask them to paste a key into
   the chat.
