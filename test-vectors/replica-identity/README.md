# Replica identity vectors

A running copy of an agent gets a DID of its own, and a replica grant from
the agent it copies: a grant whose intent names the copy as `delegatee` and
carries `replicaOf`, the parent's DID. A replica cannot hand its grant on.
The Python reference is `issue_replica_identity` in
`vouch/delegation/replica.py`. It made `vector.json`:

```
PYTHONPATH=. python test-vectors/replica-identity/generate.py          # write it
PYTHONPATH=. python test-vectors/replica-identity/generate.py --check  # is it up to date?
```

Each case is one call of `vouch_identity_rules` (`request`, with `fn`
`sign`), with the clock at `now`. K and S are as in `../identity-sign/`.
`parent`, `replica` and `other` are the K of three did:key identities (Ed25519
seeds 11, 12 and 13, each the number as 32 big-endian bytes).

- `issue`: the parent signs S with `delegatee` (the replica's DID) and
  `replicaOf` (the parent's own DID). `expect` is `{"credential"}` with `id`
  and every `proofValue` null (both are new each time; the proof must verify
  under the parent's key), or `{"error": text}`.
- `grant`: the replica grant of the first `issue` case, whole, with a fixed
  id.
- `act`: the replica (or another identity) signs under `grant`. The replica
  may act inside the grant. Asking for more than the grant (another resource
  or action), handing the grant on, or signing as someone else is refused,
  with the reference's words.
