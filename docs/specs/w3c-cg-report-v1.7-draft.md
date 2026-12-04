# Vouch Protocol CG Report, v1.7 DRAFT, Section 6.1.3 (did:webvh), Section 9 (Delegation) and related conformance

**Status:** v1.7 WORKING DRAFT. NOT published. NOT for the current CCG review.
**Baseline:** v1.6.2 (`docs/specs/w3c-cg-report.md`) remains the version under CCG review and MUST NOT be edited for this change. This document holds the v1.7 replacement text for the affected sections only; every other section of v1.6.2 is inherited unchanged.
**Change:** CH-001 (delegation redesign: replace the fixed depth limit with a non-expansion rule), and the `did:webvh` DID method as an optional issuer DID method (Section 6.1.3).
**Review status:** the core non-expansion rule, the verifier cost budgets, and the three edge policies (acceptable narrowing, chain termination, and revocation cascade) are settled following review by Alan Karp and Manu Sporny on PR #42.
**Style:** RFC 2119 keywords. W3C and ZCAP references are permitted in this specification (it is a standards document); this allowance does not extend to the public FAQ, Help, and KB.

---

## 6.1.3 did:webvh (v1.7 addition)

This section adds a DID method to Section 6.1. Support for `did:webvh` is OPTIONAL. A verifier that does not support it treats a `did:webvh` issuer as one it cannot resolve.

The `did:webvh` method, version 1.0, is specified by the Decentralized Identity Foundation: [did:webvh v1.0](https://identity.foundation/didwebvh/v1.0/). It is `did:web` with one added part, the SCID, and a DID document that is a verifiable log of its own changes. This section states how Vouch Protocol applies that specification. Where the two differ, the rules here are the rules a Vouch Protocol verifier follows.

### 6.1.3.1 Format and Location

- **Format**: `did:webvh:<scid>:<domain>[%3A<port>](:<path-segment>)*`.
- **SCID**: exactly 46 base58btc characters, a SHA-256 multihash of the log's opening entry (with every occurrence of the SCID replaced by the text `{SCID}`, canonicalized with JCS). The DID therefore commits to where its history starts.
- **Domain**: two or more ASCII labels, each 1 to 63 letters, digits or hyphens (an internationalized domain is written in its `xn--` form). The last label MUST NOT be all digits or a hexadecimal number. IP addresses in any form and `localhost` are refused. A port is 1 to 65535 with no leading zero.
- **Path segments**: percent-decoded once; a segment MUST NOT be empty, be `.` or `..`, or contain `/`, `\`, a NUL or leading or trailing whitespace.
- **Log location**: `https://<domain>[:<port>]/<segment>/.../did.jsonl`, or `https://<domain>[:<port>]/.well-known/did.jsonl` when there is no path. Each segment is re-encoded per RFC 3986.
- **Fetching**: the log is fetched once, over HTTPS, without following redirects, with the address, size and deadline rules of Section 8.3 step 2. One deadline covers the fetch and the checks, and the verifier checks it again before each entry, so a large log cannot run past it. `did-witness.json` is never fetched and watchers are never contacted.

### 6.1.3.2 Scope

A verifier that supports `did:webvh` MUST support:

- Logs whose `parameters.method` is exactly `did:webvh:1.0`, with SHA-256 multihashes and log proofs of cryptosuite `eddsa-jcs-2022`.
- The full DID syntax above.
- Verification of every entry: SCID, entry hash, version numbering, `versionTime` order, parameters, the keys allowed to sign each entry, pre-rotation (`nextKeyHashes`), and each `state.id`.
- The latest entry's `state` as the DID document, with the log's metadata (`versionId`, `versionTime`, `created`, `updated`, `scid`, `portable`, `deactivated`, `ttl`, `witness`, `watchers`).
- Resolver options that select one version by `versionId`, `versionTime` or `versionNumber`. Credential verification always uses the latest entry.

### 6.1.3.3 Log Verification

The verifier reads the whole log before it trusts any entry, and a failure anywhere refuses the whole log, even when the caller asked for an earlier version. The checks run in the order below, and the first one that fails decides the error code and text. This is the order of the reference module (`vouch/did_webvh.py`), and the shared vectors (`test-vectors/did-webvh/vector.json`) pin the result of every multi-fault case.

1. **The bytes and the lines.** The log is within the size limit, does not start with a byte order mark, and is UTF-8. It is split on `\n` (one final newline is allowed) into at least one and at most `maxEntries` lines. Then each line, in order:
   1. it is not blank, it is at most `maxLineBytes` long, it does not end with `\r` (no CRLF), it is one JSON object, it nests at most 64 levels, it repeats no member name, it holds no number outside plus or minus (2^53 - 1), and it holds no lone surrogate;
   2. it has exactly the members `versionId`, `versionTime`, `parameters`, `state` and `proof`, with `versionId` and `versionTime` strings and `parameters` and `state` objects;
   3. `proof` is a non-empty list of at most `maxProofs` objects.

   Every line is read this way before any entry is verified.
2. **Each entry, in order.**
   1. No entry follows a deactivated one, or one that emptied `updateKeys` while pre-rotation is off.
   2. `versionId` is `<n>-<entryHash>`: one dash, `n` written without leading zeros and counting up from 1 by one, and an entry hash that is a SHA-256 multihash.
   3. `versionTime` is a valid time, in UTC (`Z` or `+00:00`), later than the previous entry's, and at most 300 seconds ahead of the verifier's clock.
   4. The parameters: no member did:webvh v1.0 does not define, then no `null`, then entry 1 sets `method`, `scid` and `updateKeys`, then each parameter in this order: `method` (`did:webvh:1.0`, never downgraded), `scid` (entry 1 only), `updateKeys` (Ed25519 Multikeys, at most `maxUpdateKeys`, no duplicates), `nextKeyHashes` (at most `maxNextKeyHashes`, no duplicates), `witness` (empty), `watchers`, `portable` (`true` in entry 1 only), `deactivated`, `ttl` (a whole number from 0 to 2^31).
   5. Pre-rotation: when the previous entry left `nextKeyHashes` non-empty, this entry lists `updateKeys`, every one of them hashes into the previous `nextKeyHashes`, and it gives a new `nextKeyHashes` (an empty list switches pre-rotation off).
   6. For entry 1, the SCID: `parameters.scid` is the DID's SCID, and the SCID is the hash of the entry with the SCID written as `{SCID}`.
   7. The entry hash: the base58btc multihash of the JCS form of the entry without its proof, with `versionId` set to the previous entry's full `versionId` (to the SCID for entry 1).
   8. Every proof, in order: only the members `type`, `cryptosuite`, `verificationMethod`, `created`, `proofPurpose` and `proofValue`, all but `created` present; `type` `DataIntegrityProof`; cryptosuite `eddsa-jcs-2022`; `proofPurpose` `assertionMethod`; a valid `created` when present; a `verificationMethod` of the form `did:key:<multikey>#<multikey>` with an Ed25519 key; that key, exactly as written, among the `updateKeys` in force (the entry's own for entry 1 and under pre-rotation, otherwise the previous entry's); and a strict Ed25519 signature over the SHA-256 hash of the JCS proof options followed by the SHA-256 hash of the JCS entry without its proof.
   9. `state.id` is a bare `did:webvh` DID with the log's SCID, and it is entry 1's `state.id`. A change is `invalidDid` when the DID is not portable and `unsupported` when it is.
3. **The log as a whole.** Some entry's `state.id` is the DID being resolved; the version seen before (Section 6.1.3.6) is still in the log; the version query, if any, names an entry; and last, the selected entry is not the deactivated latest one.

### 6.1.3.4 Refusals

A verifier MUST refuse the following, each with a fixed error code (Section 6.1.3.7):

- A non-empty `witness` parameter (`unsupported`).
- A `state.id` that changes: `invalidDid` when the DID is not portable, `unsupported` when it is portable (moving a DID). A first entry with `portable: true` is accepted while the DID stays where it is.
- Any `method` other than `did:webvh:1.0` (`unsupported` for a version-shaped value such as `did:webvh:0.5` or `did:webvh:2.0`, `invalidDid` otherwise).
- A domain whose `%XX` escapes decode to non-ASCII text, that is an internationalized domain in its U-label form (`unsupported`; write the `xn--` form). Raw non-ASCII characters in the DID, a single-label domain, an IP address or `localhost` are `invalidDid`.
- A DID URL, that is a DID followed by a path, query or fragment (`unsupported`). Resolution returns the DID document and does not dereference DID URLs or add implicit services.
- A deactivated DID, when the latest entry is the selected one (`deactivated`). An earlier version can be queried, and its metadata then says `deactivated: true`.
- A log proof of any cryptosuite other than `eddsa-jcs-2022`, and ML-DSA keys in `updateKeys`.
- A log that is larger than the verifier's limits (`tooLarge`).

A `did:webvh` DID is never treated as the `did:web` DID at the same location, and the two prefixes (`did:web:` and `did:webvh:`) are always compared with their trailing colon.

### 6.1.3.5 Using the Selected State

The selected state is the DID document for credential verification, under the same rules as Section 8.3 for `did:web`:

- The state's `id` MUST be the DID exactly.
- The verification method the credential's proof names MUST have the DID as its `controller` and MUST be listed in `assertionMethod`. Keys in `updateKeys` are for signing log entries only and are never credential keys unless the state lists them under `assertionMethod`.
- **Post-quantum downgrade rule.** When the selected state lists an ML-DSA-44 key under `assertionMethod`, the verifier MUST require the post-quantum proof on the credential (Section 13.2) and check it with that key, so the proof cannot be dropped. The rule is evaluated on the selected state, which is why a verifier that must not accept an older, pre-ML-DSA state keeps the highest version seen (Section 6.1.3.6).
- The issuer DID and the proof's `verificationMethod` MUST NOT carry a query or a path beyond the fragment.

### 6.1.3.6 Highest Version Seen

A log served later with fewer entries (rolled back) or with a different entry at a known version (forked) is a way to bring back a key the DID's controller has since replaced, or to drop an ML-DSA-44 key the post-quantum rule depends on. A verifier SHOULD record the latest `versionId` it has verified for each DID and refuse a log that no longer contains it. When a log verifies and ends in a deactivation, the verifier records that latest `versionId` before it refuses the DID as deactivated, so a copy of the log from before the deactivation is refused afterwards and a deactivated DID does not come back. The reference resolvers take a record and a `seenVersionId` input, and the Python reference verifiers keep one record per process by default. A record shared between verifiers MUST keep the higher version when a version is put (compare, then set), and a verifier SHOULD read the record again just before it puts and never move it back. A record that has to forget DIDs to stay within its size forgets the one used least recently first, and never forgets a `did:webvh` trusted root.

A verifier MAY keep a verified state and reuse it, for no longer than the log's `ttl` (the Python reference verifiers keep it at most 300 seconds). A `ttl` of 0 means the state is not kept. A kept state is used only while the record has seen no newer version of the DID, and a log handed over by the caller's own fetcher is checked in full every time. The asynchronous verifier follows the same rules as the synchronous one.

### 6.1.3.7 Trusted Roots, Limits and Error Codes

**Trusted roots.** A `did:webvh` trusted root is the exact DID, SCID included. A bare domain never stands for a `did:webvh` DID, and a root is never widened to the domain or to the `did:web` DID there. A root with a query, path or fragment is refused.

**Limits.** The reference verifiers default to 1 MiB for the log, 1000 entries, 128 KiB per line, 4 proofs per entry, 32 `updateKeys` and 32 `nextKeyHashes`. Every limit is a whole number from 1 to 2^53 - 1. Callers MAY set lower limits. The log size may be raised, and never past 5 MiB. The line size may be raised too (a line is never longer than the log). The entry, proof and key counts are the most a caller may allow.

**Error codes.** Every refusal carries one of these codes, a fixed text, and (when the problem is in one entry) the 1-based line number:

| Code | Meaning |
| --- | --- |
| `invalidDid` | The DID or its log is not valid. |
| `notFound` | There is no log, or no version matches the query. |
| `unsupported` | The DID uses something outside the scope of Section 6.1.3.2. |
| `deactivated` | The selected version is the deactivated one. |
| `tooLarge` | A size or count limit was exceeded. |
| `timeout` | Resolution took longer than the deadline. |
| `fetchFailed` | The log could not be fetched. |

When a log has several problems, the first check that fails decides the error, and every implementation runs the checks in the order of Section 6.1.3.3. The shared vectors are at `test-vectors/did-webvh/vector.json`, and the Python, TypeScript, Go and Rust implementations each run them, matching the code, the text and the entry number of every case.

**Creating a DID.** The Python reference also creates a new `did:webvh` DID for an Ed25519 key (`vouch.did.webvh.create_log`, and `vouch init --webvh` on the command line): one log entry whose `updateKeys` is that key, with `portable: false`, and a state that lists the same key as `<did>#key-1` under `assertionMethod`. The `create` cases in the shared vectors fix its output byte for byte. Later entries (new keys, pre-rotation, deactivation) are made with the Decentralized Identity Foundation's `did:webvh` tools.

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

### 9.2.1 Flat Form: Grant Digests and Grant Chains

A grant made by a delegatee (a sub-grant) does not copy the chain above it. It names its direct parent grant by a digest, and the delegatee is handed a grant chain: a list of grants, root first. A credential signed under that grant chain carries one link per grant, so the chain grows by one grant per step and the JSON nesting depth stays constant.

**Grant digest.** The digest of a grant `g` is `"u" || base64url_nopad(0x12 0x20 || SHA-256(JCS(g)))`, computed over the whole grant including its `proof` (or proof set). It is a multibase (base64url, no padding) multihash (sha2-256), the same shape as `digestMultibase`. Digests are compared as exact strings: any other spelling of the same hash (another base, padding, upper case, another multihash code) does not match. A grant with no JCS form has no digest and is refused with `malformed_delegation`.

**Sub-grant.** A grant signed under a parent whose intent names a `delegatee` is bare: it has no `delegationChain`. Its `credentialSubject` carries `parentGrantDigest`, the digest of the direct parent grant. Its window is clamped to the parent's, and its capability MUST NOT be broader than the effective capability of the whole parent chain (Section 9.3, step 6). Presented on its own, a sub-grant is a credential like any other: its signature and its validity window are checked, and the verifier reports its `parentGrantDigest` with the result. Whether it was made under a trusted chain is checked with its grant chain: by verifying a credential signed under it, or by presenting the chain as a fleet (below).

**Link shape in the credential.** A credential signed under a grant chain `[G1 .. Gk]` (it names no delegatee) carries `credentialSubject.delegationChain = [L1 .. Lk]`, one link per grant, root first, in the link shape of Section 9.2. Link `Lj` has `issuer` and `subject` taken from `Gj`'s issuer and delegatee, `validFrom` and `validUntil` from `Gj`, `parentProofValue` bound to `Gj`, and `parentCredential` equal to `Gj`. Its `intent` is the intent signed at that step: `G(j+1)`'s intent, or the credential's own intent for `j = k`. The credential carries no `parentGrantDigest` of its own; its last link binds it.

**Delivery.** A grant chain is a JSON array of grants, root first. A signer accepts a single grant (a root grant, or an older grant that embeds its chain) or a grant chain. A single grant that carries `parentGrantDigest` without its ancestors is refused at signing, because the signer cannot build the links without them. Before signing, the signer checks, in this order:

- the last grant carries an intent, the new resource sits under its resource, it is signed, and it names this signer as its delegatee;
- every grant in the chain is a signed credential with an intent, issued by a DID string (an issuer object's string `id` counts);
- each grant's delegatee is the next grant's issuer;
- a link copied from an older nested grant names that grant's issuer and delegatee;
- every grant is bound to the grant before it, by the binding rule below;
- with two grants or more, no grant is broader than the grants before it on any dimension, time included;
- the new intent does not widen the effective capability of the chain.

A parent with no JCS form has no digest, and the signer refuses it.

**Binding rule (verifiers).** For every embedded `delegationChain`, each link's grant MUST be bound to the grant before it. The checks are made one link at a time, root first, and the first link that fails decides the reason. For each link, in this order:

1. The types. A `parentGrantDigest` that is present but not a string, or a `delegationChain` inside a grant that is present but not a list, is `malformed_delegation` (null is never the same as absent). A grant that carries both a digest and a non-empty embedded chain is `malformed_delegation`.
2. For the first link, the root check. Its grant MUST be a root grant. If it carries a digest or a non-empty embedded chain, the verifier reports `delegation_parent_mismatch`.
3. For link `i >= 2`, the binding. The grant's `parentGrantDigest` MUST equal the digest of the grant in link `i-1`, or (the older nested form) its embedded chain MUST be JCS-equal to links `1 .. i-1` of this credential. With neither, or with a value that does not match, the verifier reports `delegation_parent_mismatch`. A grant that cannot be put in JCS form is `malformed_delegation`.

This check runs at the end of the chain pre-filter, before any key is resolved or fetched, and only when every link's `parentCredential` is an object. Otherwise the per-link loop reports `delegation_link_unsigned` as before. The cost is one JCS and one SHA-256 per link, bounded by the size guard.

**The credential's own fields.** The rule on a grant's binding fields applies to every credential a verifier reads, and to the grants inside an embedded chain. A credential's `parentGrantDigest`, if present, MUST be a string. Its `delegationChain`, if present, MUST be a list, and an empty list is no chain. It MUST NOT carry a `parentGrantDigest` together with a non-empty `delegationChain`. Any of these breaks is `malformed_delegation`. A value of the wrong type (null, an object, a number, a boolean, or a string where a list is required) is malformed, never absent.

**Fleet.** When credentials are presented separately, root first, a verifier first refuses any entry that is not a JSON object (`credential {i} is not a JSON object`), over the whole list, before it looks at anything else. Then, before any credential is verified, each credential is checked against its neighbour, in this order:

1. The credential's own fields, as in "The credential's own fields" above: a `parentGrantDigest` that is not a string, a `delegationChain` that is not a list, or a digest together with a non-empty `delegationChain` is `malformed_delegation`.
2. The first credential MUST carry no `parentGrantDigest` and no non-empty `delegationChain`. If it does, the verifier reports `delegation_parent_mismatch`.
3. Credential `i >= 1` that carries `parentGrantDigest` MUST carry the digest of credential `i-1`. One that carries a non-empty `delegationChain` instead (an older nested sub-grant, or a credential that embeds its chain) MUST end that chain with a link whose grant is JCS-equal to credential `i-1`. A mismatch is `delegation_parent_mismatch`. A credential, or that last link's grant, with no JCS form is `malformed_delegation`.

The refusal names the credential: `credential {i}: delegation_parent_mismatch` or `credential {i}: malformed_delegation`. A credential with neither binding is read as before.

**Older nested form.** A grant that embeds its own `delegationChain` (each link embedding its `parentCredential`) is still accepted. Its embedded chain MUST agree with the credential's chain as the binding rule above describes, so every grant is tied to its exact parent. The 1 MiB size guard and the absence of a depth limit (Section 9.4) are unchanged; the guard now limits the work a verifier does, and a flat chain of many links stays well inside it.

### 9.3 Chain Validation

To verify a delegation chain, the verifier:

1. Before any signature is checked, refuses a chain whose encoded size (the UTF-8 length of its JCS form) exceeds the verifier's budget (the reference verifiers use 1 MiB), requires the relying party's trusted starting points (trusted roots; with none, the chain is refused with "the chain's starting point is not trusted"), and checks that every grant is bound to the grant before it (Section 9.2.1), reporting `delegation_parent_mismatch` or `malformed_delegation`. None of this needs a key, so it runs before any key is resolved or fetched.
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

There is no fixed maximum chain depth. The non-expansion rule (Section 9.3, step 6) is the control on authority: because no link can broaden its parent, authority along a chain can only stay equal or shrink, and can never grow without bound.

Earlier revisions (through v1.6.2) required a fixed maximum depth (RECOMMENDED 5 hops). That control is removed: at the limit, an agent that still needs to hand a slice of its authority to another agent cannot delegate, so it proxies the other agent's requests or shares its credentials, both of which grant broader authority and destroy the audit trail.

Cost control moves to the verifier. A verifier MAY cap the work it will spend validating a chain, by encoded size, depth, or cumulative validity (TTL) across the chain. This is the verifier's local, configurable choice and is NOT a protocol-level requirement; the reference verifiers refuse an encoded chain larger than 1 MiB before checking any signature, and apply a depth or cumulative-validity budget only when the relying party sets one. When a verifier rejects a chain for exceeding its budget, it MUST report `verifier_budget_exceeded` and the specific limit reached, so the delegating agent narrows earlier rather than routing around the limit. See [[PAD-022](https://github.com/vouch-protocol/vouch/blob/main/docs/disclosures/PAD-022-swarm-limits-protocol.md)] for multi-agent delegation graphs beyond simple linear chains.

### 9.5 Non-expansion (normative)

Delegation links MUST NOT broaden the parent's authority on any dimension. A link MAY restate a capability unchanged or attenuate (narrow) it. This non-expansion property is the normative basis for Section 9.3 step 6, and follows the object-capability tradition of restate-or-attenuate, consistent with UCAN and W3C ZCAP-LD.

### 9.6 Chain-Cascade Revocation

When any link in a delegation chain is revoked, whether through the credential-level BitstringStatusList (`credentialStatus`) or the DID-level `vouch.status.registry` registry, every delegation downstream of that link becomes invalid. A verifier that encounters a revoked link MUST reject the chain and all authority derived below that link, reporting `delegation_revoked`.

Key rotation is NOT treated as a cascade trigger. Delegation links SHOULD be issued to a key scoped to the delegation rather than to the issuer's long-lived authentication key, so that routine key rotation does not invalidate active chains. An issuer that prefers bulk revocability MAY instead issue to a long-lived key, accepting that revoking that key invalidates every delegation signed with it.

---

## 17. Conformance Levels (v1.7 deltas)

### 17.1 Level 1 (L1): Credential

A conformant L1 verifier that accepts a delegation chain MUST enforce the non-expansion rule (Section 9.3, step 6). Non-expansion is a core validity property of any presented chain, so v1.7 places the check at L1: any verifier that accepts a chain enforces it, even at L1.

### 17.2 Level 2 (L2): Sidecar + Delegation + Revocation

Replace the v1.6.2 delegation bullet, which read "Support delegation chains per Section 9, including the resource-narrowing rule and the depth limit of five links," with:

- Support delegation chains per Section 9, including the non-expansion rule (no link broader than its parent on any of action/target/resource/time/rate/policy; restate or attenuate), the burst-safe rate rule, trusted roots for every chain, the binding rule that ties every grant to its exact parent (Section 9.2.1), and verifier-side cost budgets. There is no fixed depth limit.

---

## Appendix C.4 Delegation chain vectors (v1.7 delta)

Replace the v1.6.2 vector description, which read "Linear chains of depth 1, 3, and 5 with valid and invalid resource-narrowing examples," with:

- Chains demonstrating valid attenuation on each dimension (action, target, resource, time, rate, policy), a valid restatement (re-delegation with unchanged scope), invalid widening on each dimension, a chain rejected by a verifier cost budget, and flat chains with the binding checked on every link. All three reference implementations (Python, TypeScript, Go) MUST produce identical accept/reject decisions and identical rejection reasons for every vector. The shared, machine-readable vectors are published at `test-vectors/delegation-attenuation/vector.json`, and the flat-chain and binding vectors at `test-vectors/delegation-chain/flat.json`, and the Python, TypeScript, and Go SDKs each run them (a module-level runner and a verifier-wiring runner) so that any divergence fails a build.

---

## Carry-over note

When v1.7 is finalized: fold these sections into a complete v1.7 document, bump the version, the dated this-version URL, and the revision line as was done for v1.6.2; re-run the no-em-dash check; and notify the reviewers whose feedback was acted on (Alan, Amir) citing the section. The delegation edge policies (acceptable narrowing, termination, revocation cascade) were resolved on PR #42 by Alan Karp and Manu Sporny.
