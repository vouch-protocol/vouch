# Heartbeat vitals service vectors

What a vitals service answers to each heartbeat it is given, step by step. The
Python reference made these files with `scripts/gen_heartbeat_vectors.py`.
Each language plays every case of each file and must give the same answers.

| File | What it is |
|---|---|
| `vector.json` | Scripts written by hand: one or more for each reason a heartbeat can be refused, lineage in its three modes, authority states, limits, and the order of the checks. |
| `random.json` | Random walks of one agent and one vitals service, made from a fixed seed: beats on time and late, beats never sent, resends, replays, wrong reveals and clocks that are off. The same form as `vector.json`. |
| `both-signatures.json` | Heartbeats with both signatures, Ed25519 and ML-DSA, and each way a second signature is refused: missing, taken off, made by another key or over another heartbeat, or by an agent whose key is not known. The same form as `vector.json`. |

The heartbeats of `vector.json` and `random.json` have the Ed25519 signature
alone, as 5.0.0 makes them, and their settings say `requirePostQuantum: false`.

Python runs them with `pytest tests/test_heartbeat_vectors.py`.

## The keys

`keys` holds every key the cases use, by name: the DID, the public key
(multikey) and the 32-byte seed in hex. The seeds are made from fixed text, so
anyone can make the same keys again.

## The shape of a case

```json
{
  "name": "first_heartbeat_accepted",
  "what": "what the case shows, in one line",
  "settings": { "did": "did:key:...", "interval": 60, "maxMissed": 2, "sessionLineage": "report" },
  "agentKeys": { "did:web:agent.example.com": "z6Mk..." },
  "revoked": [],
  "steps": [
    { "now": "2026-03-01T12:00:00Z",
      "event": { "type": "heartbeat", "request": "the signed heartbeat, as text" },
      "expect": { "ok": true, "reasons": [], "warnings": [], "livePass": { } },
      "session": { "last_interval": 0, "lapsed": false },
      "lineage": { "head": { }, "frozenKeys": [] } }
  ]
}
```

- `settings` are the vitals service's settings: the policy's `heartbeat.vitalsService`
  members, then `clockSkewSeconds`, `sessionLineage`, `trustedAuthorities`,
  `maxAuthorityStateSeconds` and `lapseRequiresReset`, and the vitals service's own
  `did`. `maxSessions` is how many sessions all agents hold together, live
  and latched (20,000 unless a case sets fewer). Agents that are not listed
  keep their lapsed and broken sessions in a quarter of it.
- `agentKeys` are the keys of agents, by DID: an Ed25519 key for an agent that is
  not `did:key`, or `{"ed25519": "z...", "mldsa": "u..."}` (a `did:key` agent needs
  `mldsa` alone).
- `requirePostQuantum` in `settings`: true asks for both signatures.
- `revoked` lists the DIDs that are revoked for the whole case.
- `journal`, when a case has it, is the vitals service's journal (`lineage.jsonl`)
  before the first step, as a file store finds it at start. Read it the way
  `heartbeat-files` says, then play the steps.
- `now` is the vitals service's clock for that step. It has a fraction when the step falls between whole seconds, as in `quarter_second_beats`. A session's `last_seen_at` keeps that fraction too, so a short interval lapses only when the agent really went quiet.
- An `event` is one of: `heartbeat` (the request text as it arrives),
  `authorityState` (a pushed state), or `reset` with `sessionId`, `newKey` or
  `authorityIssuer`.
- `expect` is the answer. `session` is the session the vitals service keeps after
  the step, with the same members as Python's. The stored heartbeat and the
  evidence are given as the SHA-256 of their text
  (`last_heartbeat_sha256`, `evidence_sha256`), to keep the file small.
  A session whose opening named a `sessionKey` also has `session_key`,
  `session_mldsa_key`, `job_restart_commitment` and `job_clean`: what a service
  that gives job passes keeps. One that gives none leaves them out.
  `lineage` is the agent's lineage record after the step: its head, the frozen
  keys and the authority records.
- `lineageTimes`, with `lapseRequiresReset`, is when the head's session started
  (`at`) and when its last heartbeat was taken (`seen`). The vitals service
  starts at the `now` of the first step, so a case with a `journal` is a
  restart. The Rust core and Python compare it; the SDKs may leave it out.
- `beats`, in the cases whose names start with `order_`, lists reasons the last
  heartbeat also earns. The answer must lead with the earlier check, never with
  one of these.

## What is compared

Everything, with two exceptions.

- **The live pass id.** Outside a quorum, a live pass's id is random. Compare the
  live pass without its `id` when `settings.quorumMembers` is empty. In a quorum
  the id is worked out from the session, so it is compared.
- **Python's wording.** A reason that starts with `schema_invalid:`,
  `canary_chain_error:` or `behavioral_digest_invalid:` is compared up to and
  with its first `:`. The text after it is Python's own message. All other
  reasons are compared whole, including the numbers in `missed_heartbeats:`
  and `stale_interval_index:`. The order of the reasons counts.

## Not in these files

The limit of refused pushes for each client (429) belongs to the web server.
The cases that fill the store set a small `maxSessions` in place of 20,000.
