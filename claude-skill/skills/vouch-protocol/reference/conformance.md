# Conformance Reference

Conformance tells you whether an implementation of Vouch Protocol gets things
right. You'd use it when you build an SDK, a fork or a port and want to show it
produces byte-correct protocol output and supports the required features.

This is about software, not robots. It's separate from robotics regulatory
conformance (`check_conformance`, the ISO and EU profiles), which grades a robot
against a regulation.

For the robotics side, the regulatory evidence pack
(`examples/robotics_ai_act_evidence_pack.py`) gathers a robot's credentials and
checks them against all five built-in profiles:

- EU AI Act high-risk
- ISO 10218
- ISO/TS 15066
- EU Machinery Regulation 2023/1230
- UL 3300

It signs one verifiable conformance attestation per profile. See the robotics
reference.

Levels build on each other. You reach a level only when every check at that level
and at all lower levels passes.

## The three levels

**L1 Credential.** The basics of signing:

- RFC 8785 JCS canonicalization (one fixed way to write JSON, so every language
  signs the same bytes)
- `eddsa-jcs-2022` sign and verify
- the validity window: an expired or not-yet-valid credential is rejected
- replay resistance: one credential shown twice to a verifier is accepted once,
  and the second answer has the code `nonce_replay`

**L2 Structural-Security.** Everything in L1, plus:

- BitstringStatusList revocation (an unsigned status list is not trusted)
- delegation narrowing on every dimension, with no fixed depth limit
- the Identity Sidecar allow and deny behaviour
- a hash-linked audit trail

**L3 State Verifiable + Post-Quantum.** Everything in L2, plus:

- the post-quantum proof set: an `eddsa-jcs-2022` proof and an `mldsa44-jcs-2024`
  proof over the same document
- the Heartbeat renewal chain
- an M-of-N vitals service quorum

Robotics is a separate profile, Robotics Conformant. It's not part of L1 to L3.

## Test your implementation (self-test)

The reference runner checks an implementation against the levels and reports the
highest one it fully meets. It ships in the package, so it runs anywhere after an
install:

```
pip install vouch-protocol
python -m vouch.tools.conformance
```

It runs these checks in-process against the SDK:

- canonicalization against the shared JCS vectors
- a sign and verify round-trip, with tamper rejection
- revocation
- delegation narrowing
- the sidecar allow and deny behaviour
- the audit trail
- the post-quantum proof set
- the heartbeat chain
- the vitals service quorum

It prints pass or fail for each check and the highest level that passed.

## The verified badge (coming)

The self-test proves conformance to yourself. A hosted verifier will turn it into
a result anyone can re-check, verified by Vouch Protocol.

How it works:

1. It sends fresh random challenges.
2. It re-checks every response on the server with the canonical core.
3. It works out the level.
4. It issues a signed `VouchConformanceCredential` unique to your implementation.

The verifier recomputes every expected answer, so you can't fake a pass by
replaying the public test vectors. Every answer is tied to its session, and no
fixed answer passes.

- The credentials an implementation signs must cover exactly the challenge's
  intent and be signed by its registered key.
- The replay check presents six credentials: three valid and three invalid
  (altered, signed by the wrong key, expired). They come in a random sequence of
  nine with repeats, answered as `{ "accepted": [...] }`. The right answer is true
  only the first time a valid one is seen.

The badge links to the credential. Anyone can re-verify the Vouch Protocol
signature and re-run the challenges.

A conformance credential proves that the named implementation answered every
challenge correctly in that session. The repository and commit it names are as
the client reported them; the service does not check them independently.

Until that is live, the `/conformance` page carries a self-declaration and shows
what a verified pass will earn.

Spec: section 17 (Conformance Levels).
