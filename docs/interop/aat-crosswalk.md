# Vouch Protocol and AAT: crosswalk

**Compared against:** `draft-niyikiza-oauth-attenuating-agent-tokens-02`,
N. A. Niyikiza (Tenuo), 26 October 2026, individual submission to the IETF
OAuth Working Group, and its official 229-vector JWS conformance suite
(`tests/vectors/aat-jws-vectors.json`, `SHA-256: b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b`).

**Vouch Protocol side:** `main` (including PR `#652` job cards and shared
counters, PR `#659` strict delegated limit comparison and currency binding,
PR `#635` cross-SDK SPIRE workload certificate checks, and
[`integrations/aat/aat_jws.py`](../../integrations/aat/aat_jws.py), which passes
**229 / 229** AAT `-02` vectors with **175 / 175** exact Section 8 steps; the
tests run every vector from the copy in
[`integrations/aat/vectors`](../../integrations/aat/vectors/NOTICE.md)).

## Summary

AAT `-02` and Vouch Protocol solve the same core problem: offline-derivable,
monotonically-narrowing delegation chains anchored at a root key and verifiable
by the enforcement point with no authorization-server round trip.

In `-01` (June 2026), AAT had argument constraints and per-call PoP while Vouch
Protocol had only URI/resource-level delegation. Since then, **both sides
closed major gaps**:

- **AAT `-02`** shipped byte-exact JWS vectors (229 cases), RFC 9864 `Ed25519`,
  explicit `typ`, `aat_hash`, duplicate JSON key rejection, IEEE 754 number
  admissibility, optional/unnamed argument rules, chain/PoP audiences, and
  enforcement-point nonces.
- **Vouch Protocol** shipped **job cards** (PR `#652`) with per-call
  `SHA-256(JCS(arguments))` binding (`job:<card_id>/sha256:<hex>`), argument
  and folder `where` rules with path traversal refusal, shared locked counters
  across parallel helper trees (`Calls`, `Different`, `Total`), one-time
  ask-first approvals (`VouchApproval`), owner-signed cascading stops
  (`sign_stop`), dual Ed25519 + ML-DSA proofs, and strict ceiling/floor
  delegation limit rules with currency matching (PR `#659`).

The two specifications now complement each other cleanly rather than competing
on the same narrow layer.

## Side-by-side comparison

| Dimension | IETF AAT `-02` | Vouch Protocol (`main`) |
|---|---|---|
| **Wire format** | JWS Compact (`aat+jwt`, `aat-pop+jwt`), RFC 9396 `authorization_details` | W3C VC v2 Data Integrity (`eddsa-jcs-2022`, `mldsa44-jcs-2024`) |
| **Per-argument constraint algebra** | Normative 9-type core (`exact`, `range`, `one_of`, `not_one_of`, `contains`, `subset`, `wildcard`, `all`, `any`) with normative `subsumes` and IANA registry | Job-card `where` rules (`value`, `within` folder containment with URL/traversal refusal, `oneOf`) and `max*`/`min*` + `currency` narrowing on grants |
| **Invocation argument binding** | Cleartext `hta` map inside PoP JWT (JCS-compared, admissible numbers only) | Privacy-preserving `SHA-256(JCS(arguments))` digest in `job:<id>/sha256:<hex>` |
| **Replay protection** | Bilateral PoP `iat` window + stateful `jti` tracking (step `7i`) + `nonce` | Built-in Guard replay store (checked before job-store slot take so replayed or refused calls spend no slot) |
| **Delegation depth** | Fixed issuer ceiling `del_max_depth` (`<= MAX_DELEGATION_DEPTH`, at least 8) | No fixed depth cap on grants; cost bounded by shared job-card counters and budgets |
| **Shared limits across parallel helpers** | Out of scope (Section 9.1.2) | Built-in `JobStore` (`MemoryJobStore`, `FileJobStore`) counting `Calls`, `Different`, and `Total` across 100+ helpers in one lock |
| **Mid-run revocation / stop** | Out of scope (Section 9.8 invites a companion mechanism) | Built-in `Guard.revoke` lineage cascade + owner-signed `sign_stop` (works offline and stops free tools too) |
| **Human step-up approval** | Out of scope | Built-in `ask: true` lines + single-use `VouchApproval` bound to exact call digest |
| **Workload identity & post-quantum** | Ed25519 required; ES256 / PS256 optional | Ed25519 + ML-DSA-44 dual proofs across 8 SDKs; SPIRE X.509-SVID checks (P-256, P-384, RSA, ML-DSA) |

## Where AAT `-02` is ahead

1. **Formal constraint subsumption lattice.** AAT `-02` Section 3.4 and 4.5
   define a complete, decidable `subsumes` algebra across 9 core types
   (including recursive `all`/`any` and inclusive/exclusive numeric ranges) with
   a 229-vector JWS conformance suite and IANA extension registry. Vouch
   Protocol's job cards intentionally keep rules small and owner-readable
   (`where` exact value, folder `within`, `Calls`, `Different`, `Total`, `ask`)
   rather than a general boolean constraint algebra.
2. **OAuth / RAR wire alignment.** AAT `-02` sits directly on RFC 7515 JWS,
   RFC 7800 `cnf.jwk`, RFC 9278 thumbprint URIs, and RFC 9396
   `authorization_details`, which makes it familiar to OAuth working group
   implementers.

## Where Vouch Protocol is ahead

1. **Shared multi-worker limits (AAT Section 9.1.2 gap).** AAT `-02` cannot
   stop 20 derived leaf holders from multiplying an allowance by 20x. Vouch
   Protocol's job cards share one locked counter (`Calls`, `Different`, `Total`)
   across the entire helper family.
2. **Lineage-scoped cascading stop (AAT Section 9.8 gap).** AAT `-02` relies on
   short lifetimes and explicitly leaves enforcement-point revocation to a
   companion document. Vouch Protocol's `sign_stop` and `Guard.revoke` stop a
   root and every derived worker immediately without waiting for `exp`.
3. **Privacy-preserving argument digests.** Vouch Protocol hashes invocation
   arguments (`SHA-256(JCS(arguments))`) instead of placing raw argument values
   inside signed tokens.
4. **Human step-up approvals, offline edge shares, and post-quantum proofs.**
   Vouch Protocol supports `ask: true` one-time approvals, split shares across
   disconnected devices (`test-vectors/job/edge.json`), SPIRE workload
   certificates across 8 SDKs, and dual Ed25519 + ML-DSA proofs.

## How they compose in code today

[`integrations/aat/aat_jws_bridge.py`](../../integrations/aat/aat_jws_bridge.py)
runs both layers together with zero change to either specification:

1. [`verify_presentation`](../../integrations/aat/aat_jws.py) enforces all 8
   steps of AAT `-02` (signature chain, monotonicity, closed-world arguments,
   PoP).
2. [`AatVouchBridge`](../../integrations/aat/aat_jws_bridge.py) pins a Vouch
   Protocol job card to that exact AAT root token's signing-input hash,
   enforcing shared multi-worker limits (`JobStore`), one-time ask-first
   approvals (`approve_request`), and immediate cascading stop (`sign_stop`)
   across all parallel AAT `-02` leaf holders.
3. [`sign_with_aat_link`](../../integrations/aat/credential_link.py) optionally
   issues a Vouch Protocol credential chained back to the owner root carrying a
   digest-only `authorizedBy` link (`scheme: "aat-02"`, `jti`, `chainRoot`,
   `rootHash`, `leafHash`, `popJti`, `argsDigest`), clamped to both the AAT
   leaf expiry and the Vouch Protocol grant window.
