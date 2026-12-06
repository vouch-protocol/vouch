# India's DPDP Act - Vouch Protocol mapping

**Status:** Draft. This mapping shows where Vouch Protocol produces evidence and
controls that support the Digital Personal Data Protection Act, 2023 (Act 22 of
2023) and the Digital Personal Data Protection Rules, 2025 (G.S.R. 846(E),
notified 13 November 2025). It is not legal advice. Have your counsel review it
before you rely on it for a compliance claim.

## Why this matters now

Vouch Protocol was started in India, so this is the mapping we put first.

The Rules come into force in three steps from 13 November 2025 (Rule 1):

| From | What starts |
|---|---|
| 13 November 2025 | Rules 1, 2 and 17 to 21 (definitions and the Data Protection Board) |
| 13 November 2026 | Rule 4 (registration and duties of Consent Managers) |
| 13 May 2027 | Rules 3, 5 to 16, 22 and 23 (notice, security safeguards, breach intimation, retention, children, Significant Data Fiduciaries, rights, cross-border transfer) |

The heaviest penalty in the Schedule to the Act, up to two hundred and fifty
crore rupees, is for failing to take reasonable security safeguards under
section 8(5). Failing to report a breach under section 8(6) can cost up to two
hundred crore rupees.

When an AI agent touches personal data, the questions the Act asks become hard
to answer: which agent read this record, on whose authority, for what purpose,
and can you prove it a year later? Vouch Protocol answers those questions with
signatures anyone can check.

## The words the Act uses

- **Data Principal**: the person the data is about.
- **Data Fiduciary**: the organisation that decides why and how the data is
  processed. It stays responsible for everything its processors do (section
  8(1)).
- **Data Processor**: anyone processing data on the fiduciary's behalf. An AI
  agent run by or for a fiduciary is one.
- **Consent Manager**: a registered platform where a person gives, reviews and
  withdraws consent (sections 2(g) and 6(7) to 6(9)).
- **Significant Data Fiduciary**: a fiduciary the government names for extra
  duties (section 10).

## Summary

**Where Vouch Protocol helps:**

- **Security safeguards (section 8(5), Rule 6).** Every agent action is signed
  before it runs, a guard refuses calls outside the agent's grant, and the agent
  never holds its own signing key when it runs behind the sidecar. Signed audit
  trails give the visibility, logs and review Rule 6(1)(c) asks for.
- **One-year logs (Rules 6(1)(e) and 8(3)).** An audit trail is hash-linked and
  its head is signed, so a log kept for a year can show it was not edited or cut
  short in that time.
- **Breach intimation (section 8(6), Rule 7).** Revocation stops a compromised
  agent or key, heartbeats notice an agent that has gone quiet or been copied,
  and the signed record of who did what supplies the facts the 72-hour report to
  the Board needs.
- **Processors (sections 8(1) and 8(2), Rule 6(1)(f)).** A delegation grant
  states, in a form a machine checks, exactly what a processor's agent may do
  and until when. The grant chain shows the fiduciary's authority behind every
  action.
- **Consent records (section 6, Rule 4, First Schedule Part B).** A consent can
  be a signed, purpose-limited grant, and its withdrawal a revocation that every
  verifier sees.
- **Right to information (section 11(1)(b)).** Signed sharing and delegation
  records list which fiduciaries and processors received a person's data.
- **Significant Data Fiduciaries (section 10, Rule 13).** Signed, verifiable
  records give the independent data auditor and the yearly Data Protection
  Impact Assessment evidence that does not rest on the fiduciary's word.

**Where Vouch Protocol does not reach (these stay with your organisation):**

- Deciding the lawful ground for processing (sections 4 and 7) and writing the
  notice (section 5, Rule 3).
- Encrypting or masking the personal data itself (Rule 6(1)(a)). Vouch Protocol
  signs actions; credentials carry a fingerprint of what was acted on, never the
  data.
- Backups and continued processing (Rule 6(1)(d)).
- Erasing data and the 48-hour notice before erasure (section 8(7), Rule 8).
- Verifiable parental consent for children (section 9, Rule 10).
- Answering grievances within 90 days (section 13, Rule 14).
- Restrictions on transfers outside India (section 16, Rules 13(4) and 15).

**Minimum conformance level recommended: L2** (sidecar, delegation and
revocation). Use L3 for a Significant Data Fiduciary.

## Requirements mapping

| Provision | What it asks (paraphrased) | Vouch Protocol mechanism |
|---|---|---|
| s.6(1) | Consent free, specific, informed, limited to the stated purpose | A delegation grant scoped to one purpose, signed by or for the Data Principal (`vouch.delegation`) |
| s.6(4)-(6) | Withdrawal as easy as giving consent; processors stop | Revoking the grant through a status list (`vouch.status`); every guard refuses the agent from then on |
| s.6(7)-(9), Rule 4, First Schedule Part B item 3 | Consent Manager keeps a record of consents given, denied or withdrawn, and of sharing | Signed consent and sharing credentials with status-list revocation, kept in a signed audit trail |
| s.8(1)-(2) | Fiduciary answers for its processors, who act under a valid contract | Delegation chains: each processor agent acts under a narrower grant from the fiduciary, checked on every call |
| s.8(3) | Data used for a decision about a person is complete and accurate | Reasoned action proofs record why an agent acted and the evidence it relied on (`vouch.profiles.reasoning`) |
| s.8(4) | Technical and organisational measures | The policy file and guards (`vouch.policy`, `vouch.guard`) |
| s.8(5), Rule 6(1)(b) | Control access to the computer resources | Guards refuse calls outside the grant; the sidecar keeps keys out of the agent; `vouch run` has the Linux kernel hold the agent to its grant |
| Rule 6(1)(c) | Logs, monitoring and review to detect, investigate and remedy unauthorised access | Per-action signed credentials, signed audit trails (`vouch.accountability.audit_trail`), and `vouch history` to read one agent's checked timeline |
| Rule 6(1)(e), Rule 8(3) | Keep logs and processing records for one year | Hash-linked audit trails with signed heads, so the year-old record shows it was not edited or cut short |
| Rule 6(1)(f) | Security terms in the processor contract | The delegation grant is the machine-checked part of that contract: scope, expiry and revocation |
| s.8(6), Rule 7(1) | Tell each affected person, without delay, what happened | The signed record shows which agent touched which data, so the notice can be specific |
| Rule 7(2) | Tell the Board without delay, with a detailed report within 72 hours | Revocation and heartbeats to stop and detect; signed history for the facts, the cause and the person behind it (Rule 7(2)(b)(ii) and (iv)) |
| s.10(2)(b)-(c), Rule 13(1)-(2) | Independent data auditor; yearly DPIA and audit, with a report to the Board | Audit trails, conformance checks and history the auditor can verify without trusting the fiduciary |
| Rule 13(3) | Due diligence that algorithmic software does not put rights at risk | Signed records of what each agent was allowed to do and did, including reasoned action proofs and accountable-autonomy records |
| s.11(1)(b) | Tell a person which other fiduciaries and processors got their data | Signed sharing records and delegation chains give a list that can be checked |

## Deployment checklist

- [ ] Run agents that touch personal data at conformance Level 2 or higher.
- [ ] Give each processor's agent a delegation grant that names its purpose and
      an expiry, and keep the grant with the processor contract.
- [ ] Turn on signed audit trails and keep them, with their signed heads, for
      at least one year (Rules 6(1)(e) and 8(3)).
- [ ] Publish a status list, and make sure your verifiers check it, so a
      withdrawn consent or a compromised agent is refused everywhere.
- [ ] Run heartbeats for long-running agents so a silent or copied agent is
      noticed early.
- [ ] Practise a breach drill: revoke an agent, then pull its signed history
      for a 72-hour report.
- [ ] For a Significant Data Fiduciary, give the independent auditor read access
      to the audit trails and the verifier keys.

## Open questions

- **Consent Managers.** First Schedule Part B, item 2, says a Consent Manager
  must not be able to read the data it helps share. Vouch Protocol signs the
  consent record; how the data itself moves is up to the platform.
- **Erasure and the one-year minimum.** Rule 8(3) asks for processing logs to
  be kept for a year, while section 8(7) asks for personal data to be erased
  once its purpose is served. Vouch Protocol credentials hold fingerprints and
  identifiers, not the data. Decide how long you keep credentials that point at
  erased data, and write that decision into your retention policy.
- **Agents as processors.** The Act does not mention AI agents. We treat an
  agent run by or for a fiduciary as a Data Processor, or as part of the
  fiduciary itself, and map its controls on that basis.

## Sources

- The Digital Personal Data Protection Act, 2023 (No. 22 of 2023), Gazette of
  India, 11 August 2023.
- The Digital Personal Data Protection Rules, 2025, G.S.R. 846(E), Ministry of
  Electronics and Information Technology, 13 November 2025.
