# Identity signing vectors

What a Vouch Protocol identity signs, the same in every language. The Python
reference made `vector.json`:

```
PYTHONPATH=. python test-vectors/identity-sign/generate.py            # write it
PYTHONPATH=. python test-vectors/identity-sign/generate.py --check    # is it up to date?
PYTHONPATH=. python test-vectors/identity-sign/generate.py --new-keys # new post-quantum keys
```

| Language | Command |
|---|---|
| Python | `pytest tests/test_identity_vectors.py` |
| Rust core | `cargo test --test interop_identity_sign` (lane 2) |

Each case is one call of `vouch_identity_rules`: `request` with `fn` set to the
name of the list it is in. The clock stands at `now`. Binary values are
standard base64, and K is as in `../identity-file/README.md`.

## The answers

| `expect` | The call must |
|---|---|
| `{"credential"}`, `{"prepared"}`, `{"parentCredential"}`, `{"keys"}` | give exactly this, apart from what is said below |
| `{"error": text}` | fail with these words |
| `{"errorStarts": text}` | fail with words that start so. The rest is each language's advice |
| `{"refusal": text}`, `{"refusalStarts": text}` | answer `{"refusal"}` with these words, or words that start so |
| `{"refused": true}` | fail. The words are the core's own |

## sign

`{"keys": K, "now", "sign": S, "postQuantum": false | true | [suites]}`.

S holds `action`, `target`, `resource`, and when given `amount`, `delegatee`,
`maxSpend`, `validSeconds`, `defaultValidSeconds`, `reputationScore`,
`credentialStatus`, `parentCredential` (a grant, or a grant chain root first).

- S with `delegatee` or `maxSpend` makes a grant. A grant made under a grant
  comes back as the whole chain, root first, ready to hand on.
- `postQuantum: true` makes the proof set with the ML-DSA-44 key, and the
  SLH-DSA key when K holds one. A list names the suites. Only keys K holds are
  used: none is ever made up.
- A score is cut to a whole number from 0 to 100.
- An amount must be a number from 0 to 2^53 - 1, never true or false.
- A credential that is not valid at `now` is refused, as when a grant starts
  later.

A new credential has a new `id` and new signatures each time, so `expect` has
them as null: `id` (the last grant of a chain), and `proofValue` in every
proof. The call's answer must equal `expect` once those are set to null, its
`id` must be `urn:uuid:` and a version 4 UUID, and every proof must verify
under K's keys.

`waiting` names the cases where Python's `Agent.sign` gives another answer
today. Take a case out of the list once it gives the vector's answer.

## prepare and attach

For a key held elsewhere. `prepare` takes `{"did", "publicKey", "now",
"sign": S}` and gives `{"prepared": {"credential", "proof"}, "signingInput"}`.
`prepared` is the credential without its proof, and the proof without its
`proofValue`; its `id` is null in `expect`. `signingInput` is the
eddsa-jcs-2022 signing input of the two: SHA-256 of the proof options in JCS,
then SHA-256 of the credential in JCS, 64 bytes.

`attach` takes `{"prepared", "publicKey", "signature"}` and gives
`{"credential"}`, only when the signature verifies under `publicKey` and that
key is the issuer's own when the issuer is a did:key. These cases are exact.

## operatorGrant

`{"textB64", "did"}`: the file an operator names in `VOUCH_GRANT`, read by the
host, judged for the agent `did`. A grant for another agent is refused; letter
case does not count here, signing makes the exact check. Reading the file stays
with the host.

## load

`{"keys": K}` gives the same K back when its parts belong together.
