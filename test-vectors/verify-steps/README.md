# Verify-steps vectors

How an identity checks a credential, one round at a time, the same in every
language. `verifyStep` asks the host for what it needs; the host fetches it and
asks again; at the end the host marks the credential used in the replay store
it shares with the guards. The Python verifier made both files:

```
PYTHONPATH=. python test-vectors/verify-steps/generate.py            # write them
PYTHONPATH=. python test-vectors/verify-steps/generate.py --check    # are they up to date?
PYTHONPATH=. python test-vectors/verify-steps/generate.py --new-keys # new post-quantum keys
```

| Language | Command |
|---|---|
| Python | `pytest tests/test_identity_vectors.py` |
| Rust core | `cargo test --test interop_verify_steps` |

## Who is accepted

Only these get as far as anything being fetched: the identity itself (`own`),
an issuer named in `trusted`, a trusted root, or a credential that carries a
delegation chain (its chain must then start at a trusted root). Anyone else
hears `the issuer is not one of the trusted keys`, after the checks of the
credential's own shape. The proofs are judged after that, so a stranger's
credential with two proofs, a proof of an unknown suite or no proof at all
hears the same words. With no `trustedRoot`, the DIDs of `own` and `trusted`
are the trusted roots.

The identity's own post-quantum keys are used only for proofs that it made
here and that carry that suite: its own credential's, or those of a grant in
the chain that it issued. So its plain credentials verify too, and a root
checks work done under its own post-quantum grant. Both names of the
ML-DSA-44 suite count (`mldsa44-jcs-2024` and the older `mldsa44-jcs-2026`).
A post-quantum key given in `trusted` is always required.

A chain that starts somewhere nobody trusts is refused with the words
`` the chain's starting point is not trusted: run `vouch trust <root DID>` ``
(and `(it is not one of the trusted roots)` after them when roots were named).
`<root DID>` stays as it is: whoever sent the credential chose the starting
point, so it is never made into a command to run.

## vector.json

Each entry of `cases` is one whole check.

| Member | What it is |
|---|---|
| `name` | What the case shows. |
| `credential` | The credential as it was received, as text. |
| `now` | The time. |
| `own` | The identity's keys without the secret halves (K of `../identity-file`, with only `did` and the public keys), or null. |
| `trusted` | `{did: {"ed25519", "mldsa44"?, "slhdsa128"?}}`, raw public keys in standard base64. |
| `trustedRoot` | When given: one DID, a list of DIDs, or `{did: Ed25519 public key in base64}`. |
| `checkStatus` | Whether status lists are read. |
| `requirePostQuantum`, `requireSuites`, `expectedResource`, `clockSkewSeconds`, `fetchHosts` | When given, as their names say. The skew is 30 seconds when left out. |
| `can` | What this host can be asked for: `documents`, `statusLists`. What it cannot be asked for counts as a failed fetch. |
| `answers` | What the host says when asked: `{"documents": {did: DID document}, "statusLists": {url: status list}}`. An answer may be an object or its JSON text. Null is a failed fetch, and the only way to say so: a document that is there but is not one JSON object (a member named twice, NaN, a whole number past 64 bits, more than 128 levels, half of a letter) refuses with "the DID document could not be read". A status list that holds `kept` is never one fetched just now. |
| `store` | What the replay store says: `first`, `used`, or `error` (it does not answer). |
| `expect` | The outcome, below. |
| `replay` | What the store was asked to mark, or null when it was not asked. |
| `asked` | Everything the host was asked for, by kind, in order. |

The outcome is `{"valid", "reason", "code", "issuer", "passport", "keep"}`.
`verifyStep` adds `help` too, the help for the reason. The cases leave it
out: help lives in `test-vectors/refusal-help`, so a runner checks it there.

- `reason` is fixed words, null when valid. `code` is null until the refusal
  codes land.
- `issuer` is the verified issuer's DID, null when refused.
- `passport` is the verified credential, as the core's decision gives it, or null.
- `keep` lists the status lists that were fetched and pass every check of a
  list, in the order they were asked for. A host may keep those for a while.

`replay.expiresAt` is the credential's `validUntil` and 120 seconds, the
largest skew any guard may allow, whatever this check's own skew is: every
guard and identity of a process shares one store. A credential valid longer
than 12 hours is not marked.

`postQuantum` holds the post-quantum keys and credentials the cases use, kept
from one run to the next.

## steps.json

`cases` cuts every case of `vector.json` (by the name in `case`) into rounds.
`answers` is all that the host has so far, and `reply` is what `verifyStep`
says to it, given the case's settings and these answers:

- `{"next": "fetch", "fetch": {kind: [names]}}`: fetch these, add them to the
  answers, and ask again.
- `{"next": "mark", "replay": {"key", "expiresAt"}, "seen": {}, "ifFirst": O,
  "ifUsed": O, "ifFailed": O}`: ask the store, and take the outcome that fits
  its answer. Only a clear first use is `ifFirst`.
- `{"next": "done", "outcome": O, "seen": {}}`: this is the outcome.

DID documents are asked for one at a time, from the root of a chain down: a DID
is not looked up before the grant that names it has verified. Status lists come
after every signature has verified, all in one round. Nothing is asked for
twice. More than `maxRounds` rounds is a refusal.

`badReplies` are texts a wrapper must never take for a valid credential. Hand
each one out as the first reply to "its own credential": the check is refused
and nothing is marked.

## Not here yet

did:webvh logs (`logs` in `can` and `answers`, and `seen` with versions in it)
are not in these cases yet. `seen` is always empty here.
