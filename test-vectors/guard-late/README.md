# Vectors for the guard's last checks

Four checks that a guard makes only when it is told to: is somebody in the chain
on a DID revocation registry, does the call come from the agent's own workload,
is the credential on an agent card good for that card, and how much does the call
spend, when only the tool can say that. The Python guard
(`vouch/guard/_engine.py`) made both files:

```
PYTHONPATH=. python test-vectors/guard-late/generate.py          # write them
PYTHONPATH=. python test-vectors/guard-late/generate.py --check  # are they up to date?
```

| Language | Command |
|---|---|
| Python | `pytest tests/test_guard_extra_vectors.py -k late` |
| TypeScript | `cd packages/sdk-ts && npx vitest run tests/guard-late-vector.test.ts` |
| Go | `cd go-sidecar && go test ./policy/ -run Late` |

`extras_kit.py` is what this generator shares with those in `agent-card`,
`other-calls`, `tool-listing`, `did-registry`, `telemetry-span` and `spiffe`.

## vector.json

A case has the members of a case in `../guard-decision`, without `step` and
`spiffe`, and these:

| Member | What it is |
|---|---|
| `by` | The check that refuses the call, by its name in `order`. Null: it is allowed. |
| `beats` | A later check that would refuse the call too. The answer must be the one of `by`. |
| `workspace` | The bindings of this server, when it checks which workload is calling: `bindings`, `trustDomains` (null: any), `acceptPresented` (a binding that comes with the call counts too) and `clockSkewSeconds`. |
| `card`, `singleUse` | An agent card, in place of `credential` and `call`. See `../agent-card`. |

A `call` may also have `spiffeBinding`, a binding that came with it, and
`peerRead`: the server looked which workload is calling, whatever it found.

A binding counts with the rule of the call it goes with. When post-quantum is
asked of the agent (the policy requires it, the call carries an ML-DSA proof, or
its ML-DSA key is pinned), a binding counts only with both proofs, the ML-DSA one
under the ML-DSA key the call was checked with. `mldsa` is the key pair of the
agent whose calls and bindings carry both proofs.

`can` and `answers` have two more kinds:

| Kind | By | The answer |
|---|---|---|
| `registry` | DID | true when it is revoked, false when it is not, null when that is not known |
| `amount` | `call` | what the call spends: a number. Anything else, and null, refuses the call. |

The registry is asked about the agent, then about who gave each grant and who got
it, root first, each DID once. The first answer that is not a clear no decides.
`asked` stops there, since the Python guard asks about one after the other.

A registry is asked only when every check before it passed. An amount is asked
for only when all but the last one passed, so a refused call asks for nothing.

## steps.json

Rounds, as in `../guard-decision/steps.json`. A guard that works in rounds asks a
registry about all of the DIDs in one round, and for an amount in a round of its
own after that.
