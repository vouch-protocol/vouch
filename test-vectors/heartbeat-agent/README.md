# Heartbeat agent vectors

What an agent signs and sends, step by step: the exact signed heartbeat of
each build and resend, and its lineage file after each step. The Python
reference made `vector.json` with `scripts/gen_heartbeat_vectors.py`. Python
runs it with `pytest tests/test_heartbeat_vectors.py`.

## The shape of a case

- `agent`: the key name (see `keys`), the DID, the `sessionId`, the
  `audience`, the `predecessor` it follows, how many `earlierReveals` it
  carries, and an `authorityState` or `null`. With a lineage file the
  `predecessor` is `null`, because the file decides it.
- `lineageStore`: `null` for no lineage file; `create` for a file made with
  the key; `missing` for a lineage folder without the file; `file` for the
  file in `lineageFileAtStart`, left by an earlier process.
- `secrets`: the canary secrets the agent makes, in order, each in multibase
  (`u` and base64url). A language gives these to the agent through its random
  source hook, one for each build, so the signed heartbeats come out the same.
- `steps`: what happens, in order. `do` is one of `record` (actions and calls),
  `build`, `resend`, `buildFails` (the signer fails), `openingResend`,
  `newSession` (`sessionId`, and `follow` when it names a session),
  `follow` and `confirm` (`sessionId`), `dropAudience` (`audience`,
  `includePending`), `adoptAudience` (`audience`) and `authorityState`
  (`state`). A step with a time has `now`.
- After each step but `record`: `expect` (the signed heartbeat, or the error),
  `intervalIndex` (the next one), and `lineageFile` (the whole file) when the
  agent has one.

## What is compared

Everything. The signed heartbeat is compared as JSON, member by member,
including the proof. No secret appears twice in a case: a secret is used for
one heartbeat only, and a build that fails throws its secret away.

## Waiting cases

`waiting` lists the scheduler scripts and the copied-process case. They will
be added after the change on branch `fix/heartbeat-recovery` lands, because
that change decides when a scheduler opens a new session and how many actions
one heartbeat carries.
