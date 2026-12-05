---
name: vouch-session
description: Create a Vouch Protocol session voucher for a multi-step task with the create_session tool. Use when an agent will take several actions in one task.
---

The user wants a session voucher that covers several actions in one task.

Steps:
1. If no purpose was given, ask for one (for example `calendar_access`) and
   stop.
2. Call the `create_session` tool with `purpose`. Leave `valid_seconds`,
   `decay_lambda` and `initial_trust` at their defaults unless the user gave
   them.
3. Show the returned voucher. Explain that its trust fades over time, and
   that `check_trust` with the voucher says whether it is still trusted
   enough for an action.
4. If the tool refuses, show the reason and the `fix` it returned. If it says
   no identity is configured, tell the user to run `vouch init` and give the key file path it prints as the signing
   key file in the plugin's settings.
