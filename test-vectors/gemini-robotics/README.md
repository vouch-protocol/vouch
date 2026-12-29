# Gemini Robotics vectors

What the guard for Gemini Robotics-ER 2 tools answers for each function call.

Each case gives a robot's signed grant, one or more function calls the way
the model sends them, and what the guard must answer: the decision
(`allowed`, `approved` or `refused`), the reason codes, the exact function
response (refusal words included) and whether the robot's hardware ran.

```
PYTHONPATH=. python test-vectors/gemini-robotics/generate.py          # write it
PYTHONPATH=. python test-vectors/gemini-robotics/generate.py --check  # play it
```

Writing signs new grants (they hold for 20 years), so the file changes each
time it is written. `--check` plays the saved file.

`declarations.json` holds the Gemini function declarations Google's Gen AI
SDK makes for the vector's tools. Every guard gives these same declarations
for the same tools. Write it on its own with `--declarations` (it needs
google-genai); `--check` checks it too. The `label_item` tool is there only
for its declaration (no grant names it): it has a description, an object
argument, an argument of a kind the mapping does not know (it gets no type)
and a default of None (written as no default, so the argument is required).

The parties are fixed Ed25519 seeds, each with an ML-DSA-44 key pair
(`mldsaPublicKey` and `mldsaSecretKey`, base64) made when the file is
written. Every grant, approval, stop, heartbeat and status list carries both
proofs, and a player checks both: it gives the guard the operator and the
person as pins, `{did: {"ed25519": key, "mldsa": Multikey}}`. Each tool
answers `<name> ran` when it runs. A step's `approval` says what the approval function returns:

| approval | the approval function returns |
|---|---|
| `approve` | the person's approval of this call |
| `none` | nothing |
| `reject` | the person's signed "no" |
| `stranger` | an approval from someone who may not approve |
| `otherCall` | an approval for another action id |
| `otherRobot` | an approval of this call for another robot |
| `repeat` | the approval the step before used |

| Language | Test |
|---|---|
| Python | `tests/test_gemini_robotics_vectors.py` |
| TypeScript | `packages/sdk-ts/tests/gemini-robotics.test.ts` |
