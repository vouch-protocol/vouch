# Vouch Protocol CG Report, v1.7 DRAFT, Section 9 (Delegation) and related conformance

**Status:** v1.7 WORKING DRAFT. NOT published. NOT for the current CCG review.
**Baseline:** v1.6.2 (`docs/specs/w3c-cg-report.md`) remains the version under CCG review and MUST NOT be edited for this change. This document holds the v1.7 replacement text for the affected sections only; every other section of v1.6.2 is inherited unchanged.
**Change:** CH-001 (delegation redesign: replace the fixed depth limit with a non-expansion rule).
**Review status:** the core non-expansion rule, the verifier cost budgets, and the three edge policies (acceptable narrowing, chain termination, and revocation cascade) are settled following review by Alan Karp and Manu Sporny on PR #42.
**Style:** RFC 2119 keywords. W3C and ZCAP references are permitted in this specification (it is a standards document); this allowance does not extend to the public FAQ, Help, and KB.

---

## 9. Delegation Chains (v1.7)

### 9.1 Overview

In multi-agent systems, a root principal may delegate authority through a chain of agents. The Vouch Protocol supports cryptographic delegation chains that preserve accountability at each hop. Delegation in Vouch follows the object-capability tradition: authority originates at a root principal, and at each link it is either restated unchanged or attenuated (narrowed), and never broadened. No delegate can grant more than it holds.

The semantics align conceptually with W3C Authorization Capabilities (ZCAP-LD) [ZCAP-LD] and the broader object-capability tradition, including the restate-or-attenuate model used by UCAN. Vouch aligns with that model but does NOT take a normative dependency on the ZCAP-LD document, whose draft is not currently maintained; ZCAP-LD is tracked informatively (Appendix A). Two design distinctions remain:

- **No JSON-LD requirement**: Delegation links use the same JCS-canonicalized JSON form as the surrounding credential, avoiding JSON-LD canonicalization.
- **Explicit resource binding**: Each delegation link MUST carry a `resource` field, ensuring that capabilities are bound to specific URIs rather than abstract action names.

### 9.2 Delegation Link Structure

Each link in a delegation chain expresses a capability across up to six dimensions: action, target, resource, time, rate, and policy. The link carries the signed grant it came from, and the capability is read from that grant: action, target and resource from its `intent`, time from its `validFrom`/`validUntil`, and the optional `rate` and `policy` from its `intent`.

```json
{
  "issuer": "did:web:alice.example.com",
  "subject": "did:web:travel-agent.example.com",
  "intent": {
    "action": "plan_trip",
    "target": "destination:Paris",
    "resource": "https://travel-api.example.com/v1/bookings"
  },
  "validFrom": "2026-04-26T09:00:00Z",
  "validUntil": "2026-04-26T11:00:00Z",
  "parentCredential": {
    "...": "the signed grant: a Vouch Credential issued by `issuer`, whose intent names `subject` as `delegatee` and MAY carry `rate` and `policy`"
  },
  "parentProofValue": "z..."
}
```

| Field | Required | Description |
|---|---|---|
| `issuer` | REQUIRED | DID of the delegator |
| `subject` | REQUIRED | DID of the delegate (recipient of authority) |
| `intent`, `validFrom`, `validUntil` | REQUIRED | The scope as written on the link. Verifiers read the scope from `parentCredential`, never from these unsigned fields. |
| `parentCredential` | REQUIRED | The signed grant. Its `intent` carries `action`, `target`, `resource`, the `delegatee` (equal to `subject`), and the OPTIONAL `rate` (`limit` per `window`) and `policy`. Its `validFrom`/`validUntil` are the time dimension. |
| `parentProofValue` | REQUIRED | Binds the link to the grant's `eddsa-jcs-2022` proof value |

A dimension that is absent on a link is treated as inherited unchanged from the parent; it cannot be widened by omission. A dimension a non-root link writes as `null`, or with the wrong type, refuses the step, so a bound cannot be erased; a malformed parent bound refuses the step too.

### 9.3 Chain Validation

To verify a delegation chain, the verifier:

1. Before any signature is checked, refuses a chain whose encoded size (the UTF-8 length of its JCS form) exceeds the verifier's budget (the reference verifiers use 1 MiB), and requires the relying party's trusted starting points (trusted roots). With none, the chain is refused ("the chain's starting point is not trusted").
2. Validates the outermost Vouch Credential signature.
3. For each link: verifies that every proof on the grant is made for `assertionMethod` by a verification method of the link's issuer and that it verifies (when the relying party requires the post-quantum profile, or the grant issuer's DID Document lists an ML-DSA-44 key under `assertionMethod`, the grant's proof set verifies in full); that `parentProofValue` binds to the grant; that the grant names a `delegatee` equal to the link's `subject`; and that the grant is within its validity window. A grant that carries `credentialStatus` is checked as Section 11.2 describes.
4. Verifies that each link's `subject` matches the `issuer` of the next link, and that the last link's `subject` is the credential's issuer.
5. Verifies that the first grant's issuer is one of the trusted roots.
6. Verifies the **non-expansion rule** for each adjacent (parent, child) pair: the child capability MUST NOT be broader than its parent on any of {action, target, resource, time, rate, policy}. A child MAY restate any dimension unchanged or attenuate (narrow) it. Restating every dimension, that is re-delegating the same authority without narrowing, is valid and is often the intended behavior. Per dimension, "not broader" is defined as:
   - **action**: a string or a list of strings; the child's set is a subset of, or equal to, the parent's. `"*"` is an ordinary string, not a wildcard.
   - **target**: as for action.
   - **resource**: child `intent.resource` equals the parent's, or extends it at a `/` boundary (trailing slashes ignored). A child resource containing a `.` or `..` path segment (raw or percent-encoded as `%2e`), a backslash, `%2F` or `%5C` in any case, or an ASCII control character is refused, because a server that normalizes the URL could land outside the parent's resource.
   - **time**: child `[validFrom, validUntil]` is within, or equal to, the parent's interval, compared to the nanosecond. A link with no window is still bounded by every ancestor's window.
   - **rate**: a rate is `{ "limit": <integer 0 to 2^53-1>, "window": <ISO 8601 duration, a month counted as 30 days> }`. With the parent at `pl` per `pw` seconds and the child at `cl` per `cw` seconds, the child is within the parent only if `cl <= pl` and `cl * ceil(pw / cw) <= pl`, computed in exact integers. The second condition keeps a burst inside the parent's window: under 10 per hour, 240 per day is refused (all 240 could fall in one hour), as is 1 per minute (60 in an hour), while 2 per 12 minutes and 10 per day are allowed.
   - **policy**: a numeric value whose key starts with `max` may only be lowered, one starting with `min` may only be raised, and any other numeric value is restated unchanged; other values are equal in the JSON data model. `policy.maxSpend` caps the `amount` of every action under the grant.
7. A chain is rejected with `scope_exceeds_parent`, naming the offending dimension (for example `resource`), if any child is broader than its parent on any dimension.

Whether a particular narrowing is *acceptable* is not a protocol concern. The system where the capability is invoked is the authority on whether a delegated scope is acceptable, in both directions: a scope that is too broad for that system's rules, or a narrowing that is not sufficient for them. A verifier MAY enforce stricter local policy through an OPTIONAL narrowing hook. This protocol requires only that no link broadens its parent.

### 9.4 Chain Growth and Verifier Cost Budgets

There is no fixed maximum chain depth. The non-expansion rule (Section 9.3, step 5) is the control on authority: because no link can broaden its parent, authority along a chain can only stay equal or shrink, and can never grow without bound.

Earlier revisions (through v1.6.2) required a fixed maximum depth (RECOMMENDED 5 hops). That control is removed: at the limit, an agent that still needs to hand a slice of its authority to another agent cannot delegate, so it proxies the other agent's requests or shares its credentials, both of which grant broader authority and destroy the audit trail.

Cost control moves to the verifier. A verifier MAY cap the work it will spend validating a chain, by encoded size, depth, or cumulative validity (TTL) across the chain. This is the verifier's local, configurable choice and is NOT a protocol-level requirement; the reference verifiers refuse an encoded chain larger than 1 MiB before checking any signature, and apply a depth or cumulative-validity budget only when the relying party sets one. When a verifier rejects a chain for exceeding its budget, it MUST report `verifier_budget_exceeded` and the specific limit reached, so the delegating agent narrows earlier rather than routing around the limit. See [[PAD-022](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-022-swarm-limits-protocol.md)] for multi-agent delegation graphs beyond simple linear chains.

### 9.5 Non-expansion (normative)

Delegation links MUST NOT broaden the parent's authority on any dimension. A link MAY restate a capability unchanged or attenuate (narrow) it. This non-expansion property is the normative basis for Section 9.3 step 5, and follows the object-capability tradition of restate-or-attenuate, consistent with UCAN and W3C ZCAP-LD.

### 9.6 Chain-Cascade Revocation

When any link in a delegation chain is revoked, whether through the credential-level BitstringStatusList (`credentialStatus`) or the DID-level `vouch.revocation` registry, every delegation downstream of that link becomes invalid. A verifier that encounters a revoked link MUST reject the chain and all authority derived below that link, reporting `delegation_revoked`.

Key rotation is NOT treated as a cascade trigger. Delegation links SHOULD be issued to a key scoped to the delegation rather than to the issuer's long-lived authentication key, so that routine key rotation does not invalidate active chains. An issuer that prefers bulk revocability MAY instead issue to a long-lived key, accepting that revoking that key invalidates every delegation signed with it.

---

## 17. Conformance Levels (v1.7 deltas)

### 17.1 Level 1 (L1): Credential

A conformant L1 verifier that accepts a delegation chain MUST enforce the non-expansion rule (Section 9.3, step 5). Non-expansion is a core validity property of any presented chain, so v1.7 places the check at L1: any verifier that accepts a chain enforces it, even at L1.

### 17.2 Level 2 (L2): Sidecar + Delegation + Revocation

Replace the v1.6.2 delegation bullet, which read "Support delegation chains per Section 9, including the resource-narrowing rule and the depth limit of five links," with:

- Support delegation chains per Section 9, including the non-expansion rule (no link broader than its parent on any of action/target/resource/time/rate/policy; restate or attenuate), the burst-safe rate rule, trusted roots for every chain, and verifier-side cost budgets. There is no fixed depth limit.

---

## Appendix C.4 Delegation chain vectors (v1.7 delta)

Replace the v1.6.2 vector description, which read "Linear chains of depth 1, 3, and 5 with valid and invalid resource-narrowing examples," with:

- Chains demonstrating valid attenuation on each dimension (action, target, resource, time, rate, policy), a valid restatement (re-delegation with unchanged scope), invalid widening on each dimension, and a chain rejected by a verifier cost budget. All three reference implementations (Python, TypeScript, Go) MUST produce identical accept/reject decisions and identical rejection reasons for every vector. The shared, machine-readable vectors are published at `test-vectors/delegation-attenuation/vector.json`, and the Python, TypeScript, and Go SDKs each run them (a module-level runner and a verifier-wiring runner) so that any divergence fails a build.

---

## Carry-over note

When v1.7 is finalized: fold these sections into a complete v1.7 document, bump the version, the dated this-version URL, and the revision line as was done for v1.6.2; re-run the no-em-dash check; and notify the reviewers whose feedback was acted on (Alan, Amir) citing the section. The delegation edge policies (acceptable narrowing, termination, revocation cascade) were resolved on PR #42 by Alan Karp and Manu Sporny.
