# Vouch conformance action

Run the Vouch conformance test in your CI and get back a level (L1 to L3) and a
Vouch-verified, re-checkable badge. The action asks the conformance worker for a
fresh challenge set, answers each challenge with the implementation under test,
and submits the transcript. The worker re-checks every response server-side with
the canonical core, so a pass cannot be faked by replaying the public vectors.

A conformance credential proves that the named implementation answered every challenge correctly in that session. The repository and commit it names are as the client reported them; the worker does not check them independently. The action
reports the repository and commit it ran in.

## Usage

```yaml
name: Conformance
on: [push]
jobs:
  conformance:
    runs-on: ubuntu-latest
    steps:
      - uses: vouch-protocol/vouch/conformance-action@main
        id: vouch
      - run: echo "Level ${{ steps.vouch.outputs.level }} - ${{ steps.vouch.outputs.badge_url }}"
```

Outputs: `level`, `badge_url`, `verify_url`. The step also writes a summary with
the per-check result and, on a pass, the badge and verify links.

## Testing your own implementation

The reference answers challenges with the published `vouch-protocol` package.
- To test a specific version or your fork, set `package` to it (any pip target).
- To test a non-Python port, replace the `respond_*` functions in `client.py`
  with your SDK's calls; the session and submit plumbing is the same.

## Checks

The worker re-checks L1 and L2, and every answer is tied to its session:
credentials must be over the challenge's own intent, signed by the key and DID
you registered and valid now; validity-window gives several credentials to
classify, with verdicts only a real verifier can find; nonce-replay presents
valid and invalid credentials in a random sequence and expects
`{ "accepted": [...] }`, true only the first time a valid one is seen; the
sidecar check gives several intents and expects one result per intent; the
status list must be signed by you for the challenge's id and indices; the
delegated child must embed the signed grant and narrow it. See
`conformance-worker/README.md` for each check.
