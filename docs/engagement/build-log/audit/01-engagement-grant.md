# Audit 01: `engagement-grant` (signed engagement grant)

Stage 1 audit for item 1 of the engagement-records program. Read only: nothing in the code was changed.

Checked against `main` at `24b41d4fb` (worktree `engagement-build`), on 2026-12-22.

## Verdict: PARTIAL

The engagement grant itself does not exist. There is no record type, no scope types, no `in_scope` check and no hard-deny list anywhere in Vouch Protocol.

What does exist is a set of building blocks the item can stand on:

- signing a grant and giving it a digest, in the Rust core and every SDK;
- sub-grant chains bound by digest, with a narrowing rule for time, rate and actions;
- strict host name and IPv4 checks in the core (written for did:web), and host, IP and port rules for kernel enforcement (in Python and Go only).

None of the seven expected outcomes is met today. One (E3, the digest) needs only a vector and a test per language once the record exists. The rest need new core code.

## Where I searched

| Place | Result |
|---|---|
| Rust core (`core/vouch-core/src`, `core/uniffi`, `core/wasm`, `core/python`) | No engagement, rules-of-engagement, CIDR, wildcard, deny-list, autonomy-level or time-zone code. Building blocks listed below. |
| Python (`vouch/`) | `kernelScope` in `vouch/tools/kernel_rules.py` is the closest match. Per-language helpers for SSRF, SPIFFE name constraints and reasoning caveats touch parts of the idea. |
| TypeScript (`packages/sdk-ts`) | Only per-language SSRF and SPIFFE helpers. |
| Go (`go-sidecar/`, `ebpf/`) | `ebpf/rules/rules.go` mirrors the Python kernel rules. |
| Swift, Kotlin/JVM, C#, C, C++ (`sdks/`) | Grant digest wrappers only. `inScope` appears in robotics tests and is unrelated. |
| `test-vectors/` | `kernel-rules/` holds host and port refusal vectors. Nothing for engagement scope. |
| `schemas/` | Only `vouch-policy-1.json`. No scope schema. |
| `docs/`, `docs/disclosures/` (PADs) | No PAD on engagement grants, rules of engagement, network scope canonical forms or hard-deny lists. PAD-136 (kernel enforcement profile) is the closest. PAD-021 discusses graduated autonomy as an idea, with no field or code. |
| `integrations/` | `integrations/aat/DESIGN.md:228` records that a `Cidr` constraint has no equivalent in Vouch Protocol's rule matcher. |
| `packages/` | Nothing related. |
| `CHANGELOG.md` | Only the kernel enforcement entries (lines 371 and 373). |
| Remote branches | 74 live branches (`gh api .../branches`). None for this concept. |
| Open pull requests (11) and issues (4) | None related. An issue search for engagement, rules of engagement, APTS, pentest and CIDR found one closed, unrelated issue (#119, contributor onboarding). |
| Earlier items in this run | None. This is item 1. |

## What exists, with evidence

### Signing and digest

- `core/vouch-core/src/issuance.rs:628` `issue_credential` and `:641` `issue_credential_dual` sign a Vouch Protocol credential (eddsa-jcs-2022, or the hybrid proof set). `:452` `prepare_credential` gives the unsigned form.
- `core/vouch-core/src/credentials.rs:112` `intent_problem` checks `action`, `target`, `resource` and `delegatee` only. Any other intent member passes through unchecked. So a grant can already carry extra fields, as `kernelScope` does.
- `core/vouch-core/src/grant_chain.rs:268` `grant_digest`: `"u"` plus base64url of `0x12 0x20` and SHA-256 of the JCS form, proof included. `:277` `multihash_text` builds the same shape from any SHA-256. `:1109` `contentDigest` gives the digest without the proof.
- The grant digest is exposed in every language: `core/uniffi/src/lib.rs:331`, `core/uniffi/src/c_api.rs:616` (`vouch_grant_digest`), `sdks/dotnet/VouchCore/Vouch.cs:138`, `sdks/swift/Sources/VouchCore/Vouch.swift:154`, `sdks/cpp/include/vouch.hpp:472`, and the JVM test `sdks/jvm/src/test/java/com/vouchprotocol/core/VouchTest.java:536` checks it against a shared vector.

### Sub-grants and narrowing

- `core/vouch-core/src/grant_chain.rs:208` `parentGrantDigest`: a sub-grant names its parent grant by digest. `credentials.rs:180` `build_sub_grant` builds one.
- `grant_chain.rs:928` `check_grant_chain` checks issuer and delegatee links, digest binding, loops and replica rules, then calls `attenuation::first_broader_step` (`:1011`) so no grant is broader than the one above it.
- `core/vouch-core/src/attenuation.rs:600` `non_expansion` compares parent and child on six dimensions:
  - action and target as string sets, child a subset (`:612`);
  - resource by `/`-boundary prefix (`:622`, `resource_within` at `:351`);
  - time window to the nanosecond (`:630`);
  - rate with exact integer burst math (`:645`, `rate_within` at `:463`);
  - policy: `max*` may go down, `min*` may go up, anything else must be restated unchanged (`:656`, `policy_not_weaker` at `:490`);
  - spend cap (`:664`).
- `attenuation.rs:550` `malformed_dimension`: a bound written as `null` or the wrong type is refused, so nobody can erase a bound.
- `attenuation.rs:714` `inherit`: a dimension a child leaves out is inherited from the parent.
- `core/vouch-core/src/delegation.rs:134` `capability_view` is what feeds those checks. It copies only `action`, `target`, `resource`, `amount` (`:154`), `rate`, `policy` (`:167`) and the validity window. Every other intent member is dropped before comparison.
- `vouch/tools/kernel_rules.py:318` `check_narrower` (and its Go twin in `ebpf/rules/rules.go`) narrows a compiled `kernelScope`: each child connect rule must match a parent rule on exact host and port. It runs at `vouch run` time (`vouch/tools/kernel_enforce.py:239`), not in the generic chain check.

### Host names and IP literals

- `core/vouch-core/src/did_web.rs:27` `is_ldh_label`: 1 to 63 letters, digits or hyphens, no hyphen at either end.
- `did_web.rs:56` `is_inet_aton_address`: detects every IPv4 form the C library's `inet_aton` accepts, including octal (`0300.0.2.1`), hex (`0xc0000201`) and short forms (`127.1`). `:38` `c_number` reads each part.
- `did_web.rs:89` to `:141` `parse_did_web`: the host must be LDH labels, at most 253 bytes, no empty label (so no trailing dot), no non-ASCII character, and not an IP address in any form.
- `core/vouch-core/src/did_webvh.rs:309` `parse_domain`, with a hex last-label check at `:385` to `:392`.
- `core/vouch-core/src/grant_chain.rs:82` `principal_id` lowers a did:web host and strips a trailing dot. Note this accepts the trailing dot by stripping it, where `parse_did_web` and the kernel rules refuse it.
- `vouch/tools/kernel_rules.py:172` `_normalize_host` and `ebpf/rules/rules.go:361` `normalizeHost`: lower-case names; IP literals in short standard form; IPv4-mapped IPv6 and zone IDs refused; non-ASCII refused ("use punycode"); a numeric last label refused. Python and Go only, not in the core.
- `test-vectors/kernel-rules/vectors.json` refusal cases include `mapped address`, `zone`, `non-ascii host`, `kelvin sign host`, `numeric last label` and `leading zero address`. There is no trailing-dot case and no hex-literal case.

### Ports and protocols

- `vouch/tools/kernel_rules.py:217` `_port` and `ebpf/rules/rules.go:406` `portOf`: an integer from 1 to 65535; booleans and strings refused. One port per entry. No ranges.
- Protocols: a kernel `connect` entry allows TCP and UDP together, and `icmp` is its own kind. There is no protocol field.

### Time

- `core/vouch-core/src/time.rs:66` `parse_protocol_time_ns`: one strict grammar, offset required (a missing offset is refused at `:125`), nanosecond precision.
- `time.rs:254` `window_state_ns` places an instant inside or outside a window. `:201` `check_clock_skew` caps skew at 120 seconds.
- Offsets run up to 23:59 either way (`time.rs:140`). APTS SE-004 treats anything beyond 14 hours as invalid.
- No time-zone names and no time-zone database anywhere in the core (`core/vouch-core/Cargo.toml` has none).
- Daily windows without a zone exist in two places: robotics `shiftWindows` (`core/vouch-core/src/robotics.rs:768` `parse_hm`, `:793` `parse_window`) and the reasoning `time_window` caveat (`vouch/profiles/reasoning/caveats.py:310` and `:361`, hour numbers).

### Near misses (same words, different meaning)

- Policy rule globs: `vouch/policy/rules.py` and `schemas/vouch-policy-1.json:294`. `*` matches one `/` segment, `**` many. Path globs, not DNS labels, and written once per language.
- X.509 name constraints: `vouch/identity/spiffe.py:537` `_domain_fits` and `packages/sdk-ts/src/spiffe.ts:365` `domainFits`. RFC 5280 meaning (a name covers all its subdomains), per language, and the Python one strips a trailing dot.
- SSRF address checks: `packages/sdk-ts/src/safe-fetch.ts:130` to `:200` (`v6ToBig`, `inV6`, `isPublicAddress`) and `vouch/net/ssrf.py:34` `_ip_is_public`. Fixed reserved ranges, per language.
- Robotics `attenuates` (`core/vouch-core/src/robotics.rs:953`): narrowing of zones, caps and shift windows for robots. A good pattern, a different domain.

## What is absent

- An engagement grant record and its schema.
- The SE-001 fields: target list, temporal boundaries with a time zone, action restrictions, asset criticality, authorization proof (a reference to the signed contract) and escalation contacts.
- Scope types: IPv4 and IPv6 prefixes, DNS wildcards, cloud resource IDs, repositories, port ranges, protocols.
- `in_scope(grant, target)`.
- A hard-deny list, and any rule where a deny entry wins inside an allowed range.
- An autonomy level and its ordering.
- Public-suffix data of any kind.
- IANA time zones and daylight-saving handling.
- Property tests in the Rust core: no `proptest` anywhere under `core/` (dev-dependencies at `core/vouch-core/Cargo.toml:84` list only `hex`). Python has Hypothesis (`pyproject.toml:169`).

## The gap, by expected outcome

**E1. A grant built from the APTS rules-of-engagement example validates, and removing any SE-001 field is refused with a stable code naming that field.**
Absent. There is no record and none of the SE-001 fields. Today's intent check (`credentials.rs:112`, `issuance.rs:149`) only knows `action`, `target`, `resource` and `delegatee`, and its refusals are sentences, not per-field codes. Needed: the record, a validator, and one stable code per missing field. The stable-code style already used is listed under "Reuse".

**E2. Equivalent inputs canonicalize to the same bytes or are refused (`EXAMPLE.com.` vs `example.com`, `::ffff:192.0.2.1` vs `192.0.2.1`, `0300.0.2.1`).**
Partial, outside the core. The kernel host rules lower-case names and refuse trailing dots, IPv4-mapped addresses and zone IDs, but they run in Python and Go only. The core has the stricter address detection (`did_web.rs:56`, `did_webvh.rs:385`) but no canonical form for scope entries. Nothing anywhere canonicalizes prefixes (host bits set, `/33`, IPv4 written inside IPv6), wildcards, cloud resource IDs, repositories or port ranges. Needed: one canonicalizer in the core for every scope entry type, with adversarial vectors.

**E3. The grant digest is byte-identical in every language.**
The mechanism exists in every language (see "Signing and digest"). Missing: the engagement grant itself, an engagement vector, and a digest test per language over it. The ADR should say which digest the later items cite: with the proof (`grantDigest`) or without it (`contentDigest`).

**E4. `in_scope(grant, target)` gives the same answer in every language, and a hard-deny entry is out of scope even inside an allowed prefix.**
Absent. No `in_scope`, no deny semantics, no prefix containment in the core. Needed: `in_scope` in the core with deny checked first (APTS SE-009 says deny is evaluated before scope), exported to every binding, with shared vectors.

**E5. A sub-grant broader in any dimension is refused (prefix, port, time, rate, autonomy level, action, removed deny entry), and a property test finds no target inside an accepted sub-grant that is outside the parent.**
Partial. Time, rate and action narrowing exist (`attenuation.rs:612`, `:630`, `:645`). Missing: prefix, port and port-range containment, autonomy-level ordering, criticality, and the rule that a child keeps every parent deny entry. The existing rules would not see an engagement scope at all, because `capability_view` (`delegation.rs:134`) drops intent members it does not know. Missing too: the proptest dev-dependency, which needs ADR approval under the dependency rule.

**E6. `*.example.com` never matches `example.com`, `evil-example.com` or `a.b.example.com.evil`, and `*.co.uk` is refused.**
Absent. No DNS wildcard matching anywhere, and no public-suffix list. APTS SE-003 asks for three distinct forms: exact name, single-level wildcard, and all subdomains (with explicit approval). The ADR must pick the spelling for each. A public-suffix list is new data: its version must be pinned so every language answers the same, it adds size to the WASM and no_std builds, and the list is published under MPL-2.0, so the license check in section 1 of the program applies.

**E7. Times outside the window, including across a daylight-saving change, are out of scope, and a window with no time zone is refused.**
Mostly absent. The core has a strict instant grammar with a required offset and a window check. It has no time-zone name, no daylight-saving rules and no time-zone database, and a fixed offset is not a time zone. Needed: a zone field, a rule for recurring or excluded windows across DST, the APTS 14-hour offset limit, and a pinned time-zone data version so every language agrees. That data is a new dependency and needs ADR approval.

## Reuse, do not duplicate

| Need | Reuse | Where |
|---|---|---|
| Canonical JSON bytes | `jcs::canonicalize` | `core/vouch-core/src/jcs.rs:22` |
| Grant digest | `grant_digest`, `contentDigest` | `core/vouch-core/src/grant_chain.rs:268`, `:1109` |
| Any other SHA-256 digest (contract reference, deny-list digest) | `multihash_text` (`pub(crate)`) | `grant_chain.rs:277` |
| Signing the grant | `issue_credential`, `issue_credential_dual`, `prepare_credential` | `core/vouch-core/src/issuance.rs:628`, `:641`, `:452` |
| Sub-grant binding | `parentGrantDigest`, `build_sub_grant`, `check_grant_chain`, `chain_capability`, `grant_chain` | `grant_chain.rs:208`, `credentials.rs:180`, `grant_chain.rs:928`, `:1027`, `:1051` |
| Action narrowing | string-set subset | `core/vouch-core/src/attenuation.rs:304`, `:612` |
| Rate parsing and narrowing | `parse_rate`, `parse_duration_seconds`, `rate_within` | `attenuation.rs:431`, `:367`, `:463` |
| Time parsing and window checks | `parse_protocol_time_ns`, `window_state_ns`, `check_clock_skew` | `core/vouch-core/src/time.rs:66`, `:254`, `:201` |
| "null never erases a bound" and inherit-by-omission | `malformed_dimension`, `inherit`, `first_broader_step` | `attenuation.rs:550`, `:714`, `:746` |
| Ordered levels (pattern for autonomy and criticality) | the `max*` / `min*` rule | `attenuation.rs:490` |
| Host labels | `is_ldh_label` | `core/vouch-core/src/did_web.rs:27` |
| Octal, hex and short IPv4 detection | `is_inet_aton_address`, `c_number`, hex last-label check | `did_web.rs:56`, `:38`; `core/vouch-core/src/did_webvh.rs:385` |
| IP literal parsing | the standard `core::net` parsers (strict, no zone IDs, available in no_std) | none in the core yet |
| Behaviour reference for host, mapped-address, zone and port refusals | kernel rules (Python and Go) | `vouch/tools/kernel_rules.py:172`, `:217`; `ebpf/rules/rules.go:361`, `:406` |
| Stable error codes | snake_case codes from `DelegationReject::code()`; `REASON_*` constants; `code: detail` reasons | `attenuation.rs:107`; `grant_chain.rs:68` to `:76`; `core/vouch-core/src/robotics_domain.rs:34` |
| One export per module | a `rules_json` entry, `{"fn", ...}` to `{"ok"}` | `attenuation.rs:1119`, `grant_chain.rs:1088`; wired at `core/python/src/lib.rs:182`, `core/wasm/src/lib.rs:3170`, `core/uniffi/src/c_api.rs:5566`, `go-sidecar/internal/core/core.go:336`, `sdks/cpp/include/vouch.hpp:721`; called from `vouch/delegation/attenuation.py:65`, `packages/sdk-ts/src/attenuation.ts:47` |
| Depth limits on JSON input | `deep_guard!` on every public function that takes JSON (a source scan enforces it) | `core/vouch-core/src/nesting.rs:440` to `:560` |
| Cross-language differential runs | the xlang harness (Python, Rust, TypeScript, Go) | `tests/xlang/__init__.py` |
| Fuzz seeds | `seed_corpus.py` and the existing targets | `core/vouch-core/fuzz/seed_corpus.py`; `core/vouch-core/fuzz/Cargo.toml:47` to `:55` |
| Deterministic vector generators | the kernel-rules and time generators | `test-vectors/kernel-rules/generate.py`, `test-vectors/time/generate.py` |

Do not reuse as code: the policy rule globs, the SPIFFE `_domain_fits` / `domainFits`, the SSRF range checks, robotics `shiftWindows` and the reasoning `time_window` caveat. Each is per-language or means something different (see "Near misses"). The SSRF range lists are still useful as a reference for the reserved and metadata ranges APTS SE-002 asks a grant to flag.

## Things the architect should know

1. **Where the scope lives decides who checks it.** Generic chain checks drop unknown intent members (`delegation.rs:134`). If the engagement scope rides inside an ordinary grant's `intent`, a verifier that does not know engagement grants will accept a sub-grant that widens it. `kernelScope` lives with this today because `vouch run` checks it separately (`kernel_enforce.py:239`). The ADR must make sure every path that accepts the chain also checks the scope.
2. **`policy` cannot carry it.** `policy_not_weaker` (`attenuation.rs:490`) requires non-numeric values to be restated unchanged, so a narrower prefix list would be refused as broader.
3. **Trailing dots are handled two ways today.** `principal_id` strips one (`grant_chain.rs:82`); `parse_did_web` and the kernel rules refuse one. The engagement canonical form should pick one and say so.
4. **Use the core's address detection, not the kernel host check.** The kernel host check is Python and Go only, and its detection of non-standard IPv4 spellings is looser than `did_web.rs:56` and `did_webvh.rs:385`. Add vectors for hex and octal forms in single-label and dotted spellings.
5. **Leave the kernel profile alone in this item.** `vouch-kernel-rules/1` has its own frozen digest vectors. Linking engagement scope to kernel rules is item 7 (`scope-compiler`).
6. **no_std.** The core also builds as no_std with `alloc`. Public-suffix and time-zone data add size to that build and to WASM. If the new module is std-only, add it to the std-only list in the source scan (`nesting.rs:442`).
7. **Developer reference.** New refusal reasons and public functions must appear in the generated reference (`CONTRIBUTING.md:5`, `scripts/reference/`).

## Where it belongs: Vouch Protocol (this repository, upstream)

The grant is a signed protocol record. It reuses Vouch Protocol's JCS, Data Integrity proofs, grant digests and grant chains, and later items (JWS envelope, scope changes, engagement log, evidence manifest, verifier, scope compiler) build on it. By the architecture rule, its parsing, canonical forms, narrowing and error codes belong once in `core/vouch-core`, with every SDK calling the core. It is not a neutral-home item (those are items 8, 9 and 25), it is not a draft for another project, and it needs no hosting, accounts or billing, so it is not operations work.
