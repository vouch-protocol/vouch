---
name: vouch-identity
description: Show the DID this Vouch Protocol agent signs as, with the get_identity tool. Use when the user asks for their agent identity or DID.
---

Call the `get_identity` tool and report the agent's DID.

If the tool says no identity is configured, tell the user to run
`vouch init` (it saves an identity and prints a key file path) and give the key file path it prints as the signing key file in the
plugin's settings. Never ask for the private key in the chat.
