# Implementer notes on draft-niyikiza-oauth-attenuating-agent-tokens-02

These notes come from building an independent Python implementation of the
AAT `-02` JWS profile and bridging verified AAT `-02` chains into Vouch
Protocol's job cards, shared counters, and signed credentials. The code is in
[`integrations/aat/`](integrations/aat/) under Apache-2.0.

- **Version tested:** `draft-niyikiza-oauth-attenuating-agent-tokens-02`
  (published 26 October 2026).
- **Official JWS test vector suite:**
  `tests/vectors/aat-jws-vectors.json` (`SHA-256: b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b`, 229 vectors).
- **Conformance result:** **229 / 229 agree** (0 differ, 0 skipped, 0 missing),
  **175 / 175 agreed denials at the exact expected Section 8 step**, and 0
  replay-state mismatches. Committed output is in
  [`integrations/aat/results/aat-02-results.json`](integrations/aat/results/aat-02-results.json),
  reproducible via
  [`integrations/aat/run_aat02_vectors.py`](integrations/aat/run_aat02_vectors.py).

The implementation in [`integrations/aat/aat_jws.py`](integrations/aat/aat_jws.py)
shares no code with `gen_vectors.py` or `tenuo`. It uses only the Python
standard library, `cryptography`, and Vouch Protocol's RFC 8785 canonicalizer
(`vouch.crypto.jcs`). The earlier CBOR / `tenuo` adapter remains in
`integrations/aat/aat_chain.py` for backwards compatibility and is now loaded
lazily so AAT `-02` JWS verification requires no `tenuo` dependency.

---

## Status of our `-01` implementer notes in `-02`

In June 2026 we recorded eight implementer findings against `-01`. Six are now
resolved or substantially improved in `-02`:

| `-01` Note | Status in `-02` | Detail |
|---|---|---|
| 1. Appendix E missing reference repo URL and licence | **Fixed** | Appendix E and Datatracker external resources now link `github.com/tenuo-ai/tenuo`, Apache-2.0, and `ietf/vectors/INTEROP.md`. |
| 2. No draft-format JWT/JWS test vectors | **Fixed** | `aat-jws-vectors.json` now ships 229 byte-exact JWS vectors covering Section 8 end to end. |
| 3. Reference `verify_chain()` skipping expiry | **N/A for JWS** | Our `-02` verifier implements Section 8 directly (steps `3e`-`3h` and `4h`-`4l` enforce expiry and clock bounds on every link). |
| 4. Producer obligation and negative widening vectors | **Partly fixed** | Widening chains are now shipped in `aat-jws-vectors.json` (`J.14`, `J.15`, `J.19`). Whether a producer MUST refuse to mint widening tokens is still left implicit in Section 6.2. |
| 5. Duplicate JSON keys hidden by stock parsers | **Fixed** | Section 8 steps `3b`, `4b`, `6b`, and `7b` explicitly require rejecting duplicate JSON member names in claims and invocation arguments, backed by vectors. |
| 6. No core path-containment constraint | **Still open (by design)** | Kept out of core; Section 5 routes domain matchers to the Extension Constraint Registry. |
| 7. PoP `hta` carries raw argument values in the clear | **Still open** | Section 7.2 still carries raw `hta` JSON objects in signed (not encrypted) PoP JWTs. |
| 8. `aat_aud` optional by default | **Improved** | `-02` adds `aat_hash`, chain `aud`, `nonce`, and requires rejecting any mismatched `aat_aud` (step `7d`); `aat_aud` remains optional unless required by deployment policy. |

---

## Remaining observations for `-03`

### 1. Digest mode for PoP `hta` (`hta_sha256`)

Section 7.2 still carries the full invocation argument map in cleartext inside
the PoP JWT (`hta`). Because JWS payloads are base64url-encoded and not
encrypted, sensitive argument values (file paths, recipient addresses, query
bodies, clinical or financial fields) leak into proxies, gateways, and request
logs, and large document arguments hit HTTP header size limits.

In Vouch Protocol's job cards (`vouch/job/`), each tool invocation signs
`job:<card_id>/sha256:<hex>` where `<hex>` is `SHA-256(JCS(arguments))`. The
enforcement point already receives the raw arguments in the invocation, checks
number admissibility and duplicate keys on them, computes `SHA-256(JCS(args))`,
and compares the digests. Allowing an optional `hta_sha256` digest claim in
`-03` (mutually exclusive with `hta`) would preserve the exact Section 8 step
`7f` security property without putting sensitive or large arguments into the
PoP JWT.

### 2. Standardizing one path-containment extension with traversal vectors

Section 3.4's core nine constraint types are clean and unambiguous to implement
and subsume. In practice, file and URL tools are the first tools people put
behind AATs, and `one_of` cannot enumerate every file under a directory.

While building Vouch Protocol's job-card `within` folder rules
(`test-vectors/job/wire.json`), the edge cases that caught bugs were path
tricks such as `app/x?/../../etc/passwd`, `app/x#/../../etc/passwd`,
`app/%2e%2e/etc/passwd`, and `app/./x`. Registering a single path-containment
extension type in the initial Section 11.2 registry with explicit normalization
and traversal rejection vectors would let independent implementations exchange
file-path bounds without custom extensions.

### 3. Shared multi-worker allowances and lineage-scoped stop (Section 9.1.2 and 9.8)

Section 9.1.2 notes that excessive use within authorized bounds is out of scope
for AATs, and Section 9.8 invites a companion mechanism for enforcement-point
revocation of a token and its descendants without waiting for `exp`.

In [`integrations/aat/aat_jws_bridge.py`](integrations/aat/aat_jws_bridge.py)
we composed AAT `-02` verification with Vouch Protocol's job cards and
`JobStore`:

- Multiple parallel workers holding distinct derived AAT `-02` leaves under one
  pinned AAT root share one locked Vouch Protocol allowance (`max` calls,
  `different` argument values, or `total` spend) without multiplying limits by
  worker count.
- Failed AAT checks spend no job-store slot, and refused job-store checks
  (`job_full`, `job_ask`, `job_stopped`) spend no PoP `jti` replay mark.
- One owner-signed stop (`sign_stop`) halts every worker under that AAT root
  immediately, even while leaf tokens still have remaining lifetime.

### 4. Minor `-02` implementation notes from hitting 175 / 175 exact steps

- **Unsecured JWS (`alg: "none"`, vector `J.14.b`):** An `alg: "none"` compact
  JWS has an empty third segment (`header.payload.`). Step `2c` (`jti`
  extraction) must tolerate an empty signature segment so that step `3a` (and
  not `2c`) rejects `alg: "none"`, while signature verification in `3b`/`4b`/`7b`
  still requires a full 64-byte Ed25519 signature.
- **Exact JSON number preservation:** Python's `json.loads` with `parse_int`
  and `parse_float` hooks makes it straightforward to preserve raw JSON number
  lexemes for both Section 3.2 integer checks (`3.0` and `2e0` rejected) and
  Section 3.4 IEEE 754 JCS admissibility (`9007199254740993` rejected,
  `9007199254740994` accepted). Using RFC 8785 ECMAScript formatting
  (`ryu-js` inside `vouch.crypto.jcs`) avoids subtle Python `repr(float)`
  divergences.

---

## Things in `-02` that worked cleanly

- Explicit typing (`aat+jwt` and `aat-pop+jwt`), RFC 9864 `"Ed25519"`,
  `aat_hash`, and trust-anchor `iss` binding close real confusion classes with
  minimal code.
- The 229-vector suite with `--steps` checking and replay-state before/after
  assertions makes independent verification fast and unambiguous.
- Optional and unnamed (`"*"`) argument rules in Section 3.3 and 4.5 are clear
  and compose cleanly with closed-world mode.
