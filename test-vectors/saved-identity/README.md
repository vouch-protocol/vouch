# Saved identity vectors

How `AgentIdentity.load()` finds, opens and refuses the identity `vouch init`
saved, the same in every language. The Python reference made `vector.json`:

```
PYTHONPATH=. python test-vectors/saved-identity/generate.py            # write it
PYTHONPATH=. python test-vectors/saved-identity/generate.py --check    # is it up to date?
```

| Language | Command |
|---|---|
| Python | `pytest tests/test_saved_identity_vectors.py` |
| Rust core | `cargo test --features identity-store --test interop_saved_identity` |

The other languages call the same code in the core.

Each scenario lists the files of a new home folder (`files`), the environment
(`env`) and the DID the caller asks for (`did`). `expect` is either
`{"refusal"}`, the words of the error, or the identity that opens: its DID, its
public key and whether a post-quantum key came with it. `{HOME}` stands for the
home folder.
