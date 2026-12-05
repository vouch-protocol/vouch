# Conformance Reference

Vouch Protocol conformance proves that an implementation, an SDK, a fork, or a
port, produces byte-correct protocol output and supports the required
feature sets. It is implementation-level, and distinct from robotics
regulatory conformance (`check_conformance`, the ISO and EU profiles),
which grades a robot against a regulation. For the robotics side, the
regulatory evidence pack (`examples/robotics_ai_act_evidence_pack.py`)
assembles a robot's credentials and checks them against all five built-in
profiles (EU AI Act high-risk, ISO 10218, ISO/TS 15066, EU Machinery
Regulation 2023/1230, UL 3300), signing one verifiable conformance
attestation per profile; see the robotics reference.

Levels are cumulative: a level is achieved only when every check at that
level and all lower levels passes.

## The three levels

**L1 Credential.** RFC 8785 JCS canonicalization, `eddsa-jcs-2022` sign
and verify, the validity window (an expired or not-yet-valid credential is
rejected), and replay resistance: one credential presented twice to a
verifier is accepted once.

**L2 Structural-Security.** Everything in L1, plus BitstringStatusList
revocation (an unsigned status list is not trusted), delegation narrowing on
every dimension with no fixed depth limit, the Identity Sidecar allow and deny
behaviour, and a hash-linked audit trail.

**L3 State Verifiable + Post-Quantum.** Everything in L2, plus the
post-quantum proof set (an `eddsa-jcs-2022` proof and an `mldsa44-jcs-2024`
proof over the same document), the Heartbeat renewal chain, and an M-of-N
validator quorum.

Robotics is a separate profile, Robotics Conformant, not part of L1 to L3.

## Test your implementation (self-test)

The reference runner checks an implementation against the levels and
reports the highest it fully satisfies. It ships in the package, so it runs
anywhere after an install:

```
pip install vouch-protocol
python -m vouch.tools.conformance
```

It runs the checks in-process against the SDK (canonicalization against
the shared JCS vectors, a sign and verify round-trip with tamper
rejection, revocation, delegation narrowing, the sidecar allow and deny
behaviour, the audit trail, the post-quantum proof set, the heartbeat chain,
and the validator quorum) and prints a per-check pass or fail with the
highest passing level.

## The verified badge (coming)

The self-test proves conformance to yourself. A hosted verifier turns it
into a re-checkable result verified by Vouch Protocol: it issues fresh random
challenges, re-checks every response server-side with the canonical
core, derives the level, and mints a signed `VouchConformanceCredential`
unique to your implementation. Because the verifier recomputes every
expected answer, a pass cannot be faked by replaying the public test
vectors. Every answer is tied to its session and no constant answer passes:
the credentials an implementation signs must cover exactly the challenge's
intent and be signed by its registered key, and the replay check presents six
credentials, three valid and three invalid (altered, signed by the wrong key,
expired), in a random sequence of nine with repeats, answered as
`{ "accepted": [...] }`: true only the first time a valid one is seen. The badge
links to the credential, so anyone can re-verify the Vouch Protocol signature
and re-run the challenges. A conformance credential proves that the named implementation answered every challenge correctly in that session. The repository and commit it names are as the client reported them; the service does not check them independently.

Until that is live, the `/conformance` page carries a self-declaration
and shows what a verified pass will earn.

Spec: section 17 (Conformance Levels).
