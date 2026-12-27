# Live authority co-sign vectors

For the `critical` tier, an authority's quorum signs its current state at the
moment of one action. The Python reference is `build_live_authority_cosign`
and `verify_live_authority_cosign` in `vouch/status/authority.py`. It made
`vector.json`:

```
PYTHONPATH=. python test-vectors/live-cosign/generate.py          # write it
PYTHONPATH=. python test-vectors/live-cosign/generate.py --check  # is it up to date?
```

Every port runs each case through `vouch_authority_state_rules` (the request
is the case's `request`, with its `fn`) and must give exactly `expect`. Binary
values are standard base64. Ed25519 seed `n` is the number `n` as 32
big-endian bytes.

- `prepare`: `liveCosignPrepare` `{authority, authorityEpoch, status,
  nonce, created}` gives `{cosign, signingInput}`: the co-sign without its
  `proofValue`, and the bytes the quorum signs. A refused one has
  `{"error": text}`, the reference's words.
- `build`: sign `signingInput` with the key of `seed`, then
  `liveCosignAttach` `{cosign, signature}` gives `{cosign}`, which must equal
  `expect` byte for byte once written in JCS.
- `verify`: `verifyLiveCosign` gives `{ok, reason, authorityEpoch,
  status}`. The cases cover a replayed nonce, a stale or future co-sign, a
  co-sign signed by a key outside the group, changed members and a changed
  signature, and a co-sign a 2-of-3 FROST group signed (`threshold`).

The FROST co-sign is random each time a group is made, so it is made once and
kept. `--new-threshold` makes it again.
