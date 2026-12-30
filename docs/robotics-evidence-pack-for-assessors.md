# The Vouch robotics evidence pack: a note for assessors

*For compliance, risk, and conformity-assessment readers. This describes what the
evidence pack is, what it proves, how you verify it yourself, and - just as
importantly - what it does not prove.*

---

## What it is

A robot accumulates claims about itself during normal operation: which machine it
is, what software it runs, what physical limits it is held to, what safety events
it recorded. Ordinarily those claims reach an assessor as a vendor's PDF: the
vendor asserts, and you decide how much to trust the assertion.

The evidence pack is the same information as **seven digitally signed credentials**,
each independently checkable with public cryptography. You do not have to trust
the vendor's report, and you do not have to trust Vouch. You re-run the check
yourself, offline, and get the same answer or you do not.

The pack is then mapped, clause by clause, onto five regulatory regimes: the
**EU AI Act** high-risk requirements, **ISO 10218-1/-2**, **ISO/TS 15066**, the
**EU Machinery Regulation 2023/1230**, and **UL 3300**. The output states, per
clause, whether the presented evidence satisfies it - or names the exact gap.

## The seven credentials, and what each one attests

| Credential | What it attests | What it cannot tell you |
|---|---|---|
| **Robot identity** | This is machine *make / model / serial*, and its software identity key is bound to a specific hardware root (a TPM or secure element) that signed the binding. | That the hardware root itself is genuine - that rests on the silicon vendor's trust chain. |
| **Model provenance** | The exact vision-language-action model, weights hash, safety policy, and configuration the robot was running. Re-signed on every over-the-air update, forming a chain of what ran when. | Whether the model is *safe* - only which model it was. |
| **Physical capability scope** | The force, speed, near-human speed, zones, and shift windows the robot is permitted. Signed, so the limit is attributable to whoever set it. | That the robot's actuators physically obey it (see "what it does not prove"). |
| **Safety record** | A tamper-evident, hash-linked ledger of safety events (incidents, near-misses, overrides, envelope breaches), summarised and signed. | That every real-world event was *recorded* - only that recorded entries were not altered or removed. |
| **Emergency stop (`KillSwitchCredential`)** | A signed stop command targeting the robot from an authority, evidencing the human-oversight intervention / interrupt path (EU AI Act Art. 14(4)(e)). | That the physical brake or safety relay stops the actuators within its rated stopping distance. |
| **Heartbeat with motion digest** | Over the last interval the robot's actual peak force, speed, near-human speed and zone breaches stayed inside the declared envelope. | Anything about intervals for which no heartbeat was produced. |
| **Perception provenance** | The sensor frames the robot acted on, bound by hash to the robot's key and hash-linked in sequence. | That the sensors were not physically spoofed upstream of capture. |

## How you verify it yourself

No account, no vendor portal, no network call to us. Everything below runs on
your own machine against the artifact you were given.

1. **Get the artifact.** The pack is JSON - seven credentials plus one signed
   conformance attestation per regime.
2. **Install the open-source reference implementation.** `pip install
   vouch-protocol` (or use the TypeScript, Go, Rust, C, Swift, JVM, .NET or C++
   implementations - all reproduce identical results byte for byte).
3. **Check each signature** against the issuer's published public key. The
   format is the W3C Verifiable Credentials Data Integrity standard with the
   `eddsa-jcs-2022` cryptosuite - not a Vouch-proprietary format.
4. **Re-run the conformance check** yourself: `check_conformance(credentials,
   "eu-ai-act-high-risk")`. You get a deterministic report - same inputs, same
   output, on any implementation.
5. **Verify the assessor's attestation**, which binds the full report by
   cryptographic digest. Alter one character of the embedded report and
   verification fails.

The critical property: **step 4 does not depend on us.** If our implementation
and yours disagree, that is a bug you can demonstrate.

## The worked artifact

This is the actual, unedited output of the reference example
(`python examples/robotics_ai_act_evidence_pack.py`). Note that the first block
deliberately shows an *incomplete* pack, so you can see the tool reporting gaps
rather than only successes:

```text
base credential set (identity, provenance, scope, safety record, emergency stop):
  eu-ai-act-high-risk      CONFORMS (5/5)  EU AI Act high-risk systems
    citations: 5 unverified-secondary
  iso-10218                CONFORMS (4/4)  ISO 10218-1/-2 industrial robots
    citations: 4 unverified-secondary
  iso-ts-15066             GAPS     (2/3)  ISO/TS 15066 collaborative robots
    citations: 3 unverified-secondary
    gap: ISO/TS 15066:2016, 5.2: Continuous monitoring of the collaborative operation
  eu-machinery-2023-1230   CONFORMS (4/4)  EU Machinery Regulation 2023/1230
    citations: 4 unverified-secondary
  ul-3300                  GAPS     (3/4)  UL 3300 service, communication, and mobile robots
    citations: 4 descriptive
    gap: UL 3300, sensing integrity: Integrity of perception used for safe operation

full evidence pack (7 credentials):
  eu-ai-act-high-risk      CONFORMS (5/5)  EU AI Act high-risk systems
    citations: 5 unverified-secondary
  iso-10218                CONFORMS (4/4)  ISO 10218-1/-2 industrial robots
    citations: 4 unverified-secondary
  iso-ts-15066             CONFORMS (3/3)  ISO/TS 15066 collaborative robots
    citations: 3 unverified-secondary
  eu-machinery-2023-1230   CONFORMS (4/4)  EU Machinery Regulation 2023/1230
    citations: 4 unverified-secondary
  ul-3300                  CONFORMS (4/4)  UL 3300 service, communication, and mobile robots
    citations: 4 descriptive

signed attestations (5 profiles):
  eu-ai-act-high-risk      verifies=True  reportDigest=uF-qbq9wic4JtFtx...
  iso-10218                verifies=True  reportDigest=uUFYccEpaDKzBw-G...
  iso-ts-15066             verifies=True  reportDigest=uTYVY2iZHmUGszKP...
  eu-machinery-2023-1230   verifies=True  reportDigest=uA-YcY7TDl7-tTSJ...
  ul-3300                  verifies=True  reportDigest=u2g1UzA3DItc_6bk...
```

Three things worth noticing. The tool **names the specific open clause** rather
than failing silently - a missing motion digest is reported as the ISO/TS 15066
continuous-monitoring clause, and missing perception provenance as the UL 3300
sensing-integrity clause. `reportDigest` binds each attestation to one exact
report; a later edit to the report invalidates it.

And every result states **how well-sourced its clause references are**, on the
line directly beneath the verdict. `unverified-secondary` means the mapping is
believed sound but the clause number came from secondary sources rather than
the standard or Official Journal itself; `descriptive` means the entry names a
topic and cannot be looked up at all, which is why every UL 3300 line reads
that way. A UL 3300 result that says CONFORMS (4/4) and, immediately below,
`4 descriptive`, is telling an assessor exactly how far to trust it. The
provenance travels inside the signed attestation too, so it cannot be dropped
in transit.

## What this does not prove

Stated plainly, because an overstated claim here would be worse than no claim.

- **It is not a certification, and not a substitute for one.** Nothing here
  makes a robot compliant or authorises CE marking. It produces evidence that
  a conformity-assessment process can consume.
- **The clause mapping is a reference crosswalk, not legal advice.** It is our
  reading of how a credential relates to a clause. A notified body's reading
  governs. The mapping is published openly so it can be argued with; see
  `docs/robotics-conformance-crosswalk.md` for the per-clause assessment,
  including where we consider the evidence only partial.
- **Cryptography proves attribution and integrity, not physics.** A signed
  scope credential proves *who declared* a 0.5 m/s near-human limit and that the
  declaration was not altered. It does not prove the actuators obeyed it. The
  heartbeat's motion digest is the robot's own self-report; it is tamper-evident,
  not independently witnessed.
- **A signature says nothing about the truthfulness of the signer.** If a robot
  is compromised, or an operator signs false data, the credential faithfully
  records that false claim - attributably. The value is that the claim is
  non-repudiable and traceable to a key, not that it is true.
- **Absence of evidence is not covered.** The ledger proves recorded entries
  were not tampered with. It cannot prove nothing was omitted before recording.
- **Standards coverage is uneven, and every report says so.** ISO 10218,
  ISO/TS 15066 and UL 3300 are paywalled, and the EU texts were read from a
  third-party reproduction rather than EUR-Lex, so no clause in any built-in
  profile is currently marked `verified-primary`. The per-requirement
  `citation` field and the report's `citations` summary carry this into every
  result and every signed attestation; the crosswalk records the specific
  doubts, including an unresolved conflict over the ISO/TS 15066
  power-and-force-limiting clause number and the fact that ISO 10218-1/-2:2011
  were superseded by the 2025 editions.

## Maturity, honestly

This is an **open-source reference implementation**, not a certified product.
The formats are open and vendor-neutral, built on W3C Verifiable Credentials
rather than anything proprietary. Nine independent implementations (Python,
TypeScript, Go, Rust, C, C++, Swift, JVM, .NET) produce byte-identical output,
and a shared interop vector pins that equivalence in CI.

What does not exist yet: certified or maintained regulatory profiles, hosted
continuous monitoring, an auditor evidence portal, or any third-party attestation
that the crosswalk is correct. Those are deliberately out of scope for the open
layer.

**The proposition is reproducible evidence, not certification.** If that is
useful to your assessment process, the most productive next step is to take the
worked artifact above, verify it independently, and tell us where the crosswalk
is wrong.

---

*Reference implementation: <https://github.com/vouch-protocol/vouch> ·
Evidence pack: `examples/robotics_ai_act_evidence_pack.py` ·
Clause-by-clause assessment: `docs/robotics-conformance-crosswalk.md`*
