# Heartbeat agent vectors

What an agent signs and sends, step by step: the exact signed heartbeat of
each build and resend, and its lineage file after each step. The Python
reference made `vector.json` with `scripts/gen_heartbeat_vectors.py`. Python
runs it with `pytest tests/test_heartbeat_vectors.py`.

## The shape of a case

- `agent`: the key name (see `keys`), the DID, the `sessionId`, the
  `audience`, the `predecessor` it follows, how many `earlierReveals` it
  carries, an `authorityState` or `null`, and `postQuantum`: false here, so each
  heartbeat has the Ed25519 signature alone (an ML-DSA signature is different
  each time). With a lineage file the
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
  `follow` and `confirm` (`sessionId`), `dropAudience` and `adoptAudience`
  (`audience`) and `authorityState` (`state`). A step with a time has `now`.
  The table below says what each `do` is for a port.
- After each step but `record`: `expect` (the signed heartbeat, or the error),
  `intervalIndex` (the next one), and `lineageFile` (the whole file) when the
  agent has one.

## What each step is for a port

The steps are named after what happens to the agent. A port that works
through the core's agent events plays each one this way. Every port uses
this one mapping.

| `do` | What a port does |
|---|---|
| `record` | Records each action (its leaf hash) and each call, as a developer would. They go into the next `build`. |
| `build` | `tick` answers `build`; the port sends `build` with the next canary values and what was recorded, signs, and sends `signed`. `expect.request` is the text it would send. |
| `resend` | The last heartbeat got no answer (`answers` with `null`); `tick` then answers `sign` with the same heartbeat, dated as the case says. |
| `buildFails` | As `build`, but the signer fails. The port keeps the agent state it had before the build, so the next `build` is the same interval. |
| `openingResend` | The first `tick` after `agentStart` with the lineage file the case gives: it answers `sign` with the opening no vitals service confirmed, or nothing to send again. |
| `newSession` | `newSession`, with `follow` when the case names one. |
| `follow` | Sets the session the next opening follows, before the first heartbeat. In the core's events this comes from a lineage answer to an opening; a port may drive it through its own test hook, as long as the next opening is the one the case gives. |
| `confirm` | A vitals service took a heartbeat of that session: an accepted `answers` event. A port may drive it through its own test hook, as long as the lineage file and the next opening are the ones the case gives. |
| `dropAudience`, `adoptAudience` | `audience`: the session stops naming that audience, or starts naming one. `changed` says whether it did. |
| `authorityState` | `authorityState` with the state. |

## What the cases pin

- A heartbeat carries at most 10,000 actions, the oldest first, the first
  heartbeat too (`opening_fits_120_actions`, `opening_fits_12000_actions`).
- When a new session starts before a vitals service took the last heartbeat, that
  heartbeat's actions and counts go into the new session's first heartbeat
  (`new_session_carries_waiting_heartbeat`). Once taken, they do not
  (`new_session_after_accepted_heartbeat`).
- An opening from an earlier process that is dated ahead of the clock is sent
  again dated by the clock (`restart_with_opening_dated_ahead`).
## What is compared

Everything. The signed heartbeat is compared as JSON, member by member,
including the proof. No secret appears twice in a case: a secret is used for
one heartbeat only, and a build that fails throws its secret away.
