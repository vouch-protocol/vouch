# Conformance receipt vectors

Liveness receipts (`ConformanceReceipt`): made, checked, and counted over time
into a trust value and a revoke decision. The Python reference made
`vector.json` with `scripts/gen_heartbeat_vectors.py`. Python runs it with
`pytest tests/test_heartbeat_vectors.py`.

## The kinds of case

| `kind` | In | Out |
|---|---|---|
| `build` | `input`: the prober's key name, subject, surface, criteria, result, `observedAt`, and the receipt `id` when one is made | the signed receipt, or the error |
| `verify` | a `receipt` and a `publicKey` | `ok`, and the subject (`{}` when it does not verify) |
| `history` | `receipts`, the time `at`, the holder, the prober's key and the settings | `lastConformant`, `trust` and `revoke`, or the error |
| `revocationEntry` | the status list credential, the index and the id | the `credentialStatus` entry |

The proof of a built receipt is made at the time of the observation, so
`created` is `observedAt`. The receipt `id` is given, because Python makes a
random one.

## What is compared

- A built receipt: every member, including the proof value.
- `lastConformant`: the time, to the microsecond.
- `trust`: a number, to the last bit. Python works the power out exactly, so
  it does not change from machine to machine. A language without an exact
  power may compare it with a relative tolerance of `1e-12`.
- `revoke` and `ok`: exactly.
- An error: that there is one. The text is Python's own.
