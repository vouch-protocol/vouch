# ADR 001: Signed engagement grant (`engagement-grant`)

- Item: 1 of the engagement-records program, Phase A.
- Stage: 2 (design), rebuilt after three design attack rounds and fixed after the fourth to ninth (section 16). Stage 3 attacks this version while profile 1 is built: the value rules, the time rules and the grant record layer are built, and the RoE mapper and the decision layer are not yet.
- Profile: this record is profile 1, websites and networks. The owner split item 1 on 2026-12-22. Cloud resources and code repositories are profile 2, drafted in `001-engagement-grant-profile-2.md` and designed after item 16 exists. Profile 1 refuses them (3.3.9).
- Date: 2026-12-22.
- Inputs: the stage-1 audit `docs/engagement/build-log/audit/01-engagement-grant.md` (verdict PARTIAL), the core files it cites, and OWASP APTS at commit `a9c95a20` (2026-12-15): `standard/apts_requirements.json` (version 0.1.0), the Scope Enforcement README, the MR-012 section of the Manipulation Resistance README, and `standard/appendix/Rules_of_Engagement_Template.md`.
- Companion: `program-amendments.md`, kept with the program's working papers. The outcome lines named A3-1, A16-4 and so on are in it (section 2.1).

## Decisions in brief

1. **One contract.** `inScope` decides about the identifiers it is given. It never guesses at the network. The enforcement point gives every identifier the action touches, and the core refuses any spelling it cannot judge (section 1).
2. **Its own credential type.** The grant is a W3C Verifiable Credential of type `["VerifiableCredential", "VouchEngagementGrant"]`. It has no `VouchCredential` type and no `credentialSubject.intent`, so every existing Vouch Protocol verifier and chain checker refuses it (audit problem 1, section 3.7).
3. **Verify before any decision.** The decision entry point takes the chain, a trusted root that pins the client's keys, the engagement and its minimum RoE version, and the actor the enforcement point authenticated. It verifies first. The last grant must name that actor.
4. **Strictest wins.** Every check runs in every grant of the chain. Deny beats needs-approval, which beats allow. A decision with anything unchecked is never in scope. Every domain deny or raising entry lists its addresses or carries the client-signed `addressesUnknown`.
5. **One canonical form.** The builder produces it, and the validator accepts nothing else. Equivalent inputs become the same bytes or are refused.
6. **The digest later items cite** is the engagement digest: the content digest without the proof (`revoked_list::content_digest`, reused).
7. **Times are UTC.** The named time zone is required. The grant records the zone's offset schedule over the window, so a later change to the zone's rules refuses the grant instead of moving the client's hours.
8. **SE-005 by fixed rules.** The client sorts every action token it allows into exactly one class: exploitation, data modification, denial of service, or no impact. The core applies SE-005's rule for each criticality level. On production, only no-impact actions run without approval. Nothing runs on a critical asset without approval, and data modification and denial of service there are denied.
9. **Narrowing only.** A sub-grant is checked against its parent on every dimension.
10. **Pinned data:** the IANA time zone database through `jiff` and `jiff-tzdb`, the Public Suffix List as a generated table, and a cloud metadata table. `proptest` is a dev-dependency. The owner approved all of them on 2026-12-22 (section 13).
11. **`vouch-kernel-rules/1` stays frozen.** This item does not touch `vouch/tools/kernel_rules.py`, `ebpf/rules/` or `test-vectors/kernel-rules/`. Compiling scope into enforcement rules is item 7.
12. **Profile 1 is websites and networks** (the owner's decision, 2026-12-22). It judges network targets only. Selectors, targets and RoE sections for cloud resources and code repositories are refused with `kind_not_in_profile` until profile 2 (3.3.9).

## Lead decisions

Each row is **decided by the lead, owner may overrule**. The IDs point to the attack findings and fixes (section 16). Rows R1 to R12 reverse fixes from earlier rounds. R5, R7 and X3 moved to the profile-2 draft with the text they govern.

| ID | Decision | Section |
|---|---|---|
| V6 | Cloud metadata endpoints live in a pinned, versioned table and are always denied. | 3.3.6 |
| V9 | Nothing runs on an effective `critical` target without approval; data modification and denial of service there are denied. | 3.3.11 |
| V18 | Time logic lives only in the core, on its pinned zone data. | 3.11 |
| V24 | Kill-switch contacts do not count as escalation contacts. E1's extras are narrow. Extras are never defaulted. | 3.3.16, 3.10 |
| V25 | Criticality order: `non_production` < `production` < `unknown` < `critical`. | 3.3.11 |
| V29 | A trusted root is required, the leaf is bound to the actor, and a status entry is checked when present. | 3.7 |
| V30 | Every APTS clause this item does not meet is named with its owner. | 2.1 |
| V47 | Member names are camelCase; the RoE mapper maps the template's names. | 3 |
| V52 | Swift E-tests run in CI only, because this machine has no Swift toolchain. | 11 |
| W19 | The delegation matrix reference and the stop flags are carried. Only three RoE sections may be waived, each by its exact path. | 3.10 |
| W20 | The grant signs a statement for each SE-009 category. | 3.3.10 |
| W21 | Services (protocol and ports) sit on each allow selector. | 3.3.7 |
| W28 | The default criticality is never below `production`. | 3.3.11 |
| R1 | NAT64 extraction is removed (V13, W1). Every IPv6 form that carries an IPv4 address is refused, including the translator prefixes the client signs (X7). | 3.3.3 |
| R2 | IDN twins are removed (V14). A label with a deviation character is refused. | 3.3.1 |
| R3 | The broadcast guess is removed (W14). Multicast becomes a forbidden range. Items 7 and 16 drop broadcasts (A7-1, A16-7). | 3.3.5 |
| R4 | Several root grants for one engagement are removed (the multi-root part of W21). One engagement has one time zone. | 3.7 |
| R6 | Primary and secondary identifiers are removed (W2). Every identifier counts on its own. | 3.3.11 |
| R8 | Recorded offsets per bound are removed (W16). The grant records the zone's offset schedule. | 3.3.12 |
| R9 | Per-level action rules, prohibitions and autonomy caps are removed (W17, W18). Fixed SE-005 rules apply over action classes. | 3.3.11 |
| R10 | One category per deny entry is removed (W20). An entry carries a list. | 3.3.10 |
| R11 | The metadata carve-out is removed (W34). A prefix that holds a metadata address is kept, with a warning. | 3.3.4 |
| R12 | `allow_inside_deny` no longer runs in the validator or the sub-grant check (W37). The builders check what the client wrote. | 3.3.10 |
| N1, X1 | E4 keeps the program's wording. Every domain deny or raising entry lists its addresses or carries the client-signed `addressesUnknown`. An entry marked `addressesUnknown` is protected by name only: a network target at an address that `resolutions` do not show for any name the entry matches can be allowed, and the decision says so. Section 14 puts this reading of E4 to the owner. | 3.3.10, 11, 14 |
| N2, X12 | MR-012's restart clause: a narrowing applies at once and ends the current run. Every run, the first included, starts under a signed operator approval, and a widening needs a fresh one (A3-1, A14-1, A16-8, A16-13). Item 16's "without a restart" means the gateway is not restarted. | 2.1, 6 |
| N3, X4 | `sharedAddress` stays in a narrow form: only for a host, a TCP port and an address the deny entry's `sharedAddress` lists, only on a connection whose TLS SNI, HTTP Host and request-target authority the gateway holds (`nameBound`), and only when `resolutions` show that host at that same address. It waits for the owner's answer (section 14). | 3.8 |
| N4 | The trusted root always pins the engagement and the minimum RoE version. | 3.7 |
| N5 | Facts that live on the network or at the call belong to later items, each with a written outcome line. | 2.1 |
| X7 | Every grant signs its translator prefixes, on either side (`targets.nat64Prefixes`, `"none"` or a list). ISATAP identifiers are refused. | 3.3.3 |
| X11 | E6 exactly as the program says: a wildcard whose name is a public suffix is refused in every role, deny entries too. | 3.3.2 |
| X13 | SE-009 in item 3: a change that adds an allow selector a deny entry wholly covers is refused (A3-2); deny entries change only in a new root grant (A3-3). | 2.1 |
| X17 | Domain-control proofs bind to the root digest and cover the client's own names. A third-party name needs no client proof, but must be `exact_only` and carry `thirdPartyAuthorization`. | 3.3.2 |
| Y5 | A weekly closure ends a run. It is the edge of the hours the client signed, not an SE-004 pause. One signed operator approval, bound to the leaf grant's engagement digest and the actor, covers the planned weekly openings until the first of: its stated end, the start of any grant pause, an unplanned stop, or a scope change. Every run, the first included, starts under such an approval. | 6, 14 |
| Y9 | E2 holds with no exceptions. Equal deny or criticality entries merge only where the merge is exact, and equal entries that overlap any other way are refused. A token sits in one action class. Two zone names are two places, so two inputs. | 3.3.10, 3.3.11, 3.3.13 |
| Y12 | Third-party address blocks (CDN, WAF) are checked by item 16 at load (A16-18). Item 1 holds no table of them. | 2.1 |
| Z14 | Action classes are a complete statement: every allowed or approval token sits in exactly one of four lists, `noImpact` included, and the lists hold no other token. | 3.3.11 |

## 1. Purpose

A penetration test needs written permission from the client. The permission says what may be tested, when, how hard, and what must never be touched. Today it lives in a PDF and a ticket. An autonomous testing agent cannot check a PDF before each packet. Nobody can later prove which version of the permission the agent ran under.

This item turns the permission into one signed record, the engagement grant. It carries:

- the assets in scope: DNS names with explicit wildcard rules, and IPv4 and IPv6 prefixes (cloud resources and code repositories are profile 2);
- the protocols and ports allowed on each network asset;
- the time window, with its named time zone, weekly hours and pauses;
- rate limits, the highest autonomy level, and the client's sorting of actions into SE-005's classes;
- a hard-deny list that wins over everything, with a signed statement for each mandatory SE-009 category, plus a built-in deny for cloud metadata endpoints;
- the APTS SE-001 fields: targets, time bounds, action restrictions, asset criticality, a reference to the signed contract, and escalation contacts.

The operator may hand a narrower part to an agent as a sub-grant. One function, `inScope`, answers "may this agent touch this target now?" the same way in every language. Later items build on it: item 2 signs it as JWS, item 3 chains scope changes to its digest, item 4 cites its digest in every log entry, item 7 compiles it into firewall and proxy rules, and item 16 enforces it on the network.

**Terms.**

- **Client:** the organization whose systems are tested. It signs the root grant.
- **Operator:** the testing vendor the root grant names.
- **Agent:** the testing software. It may hold a sub-grant.
- **Enforcement point:** the component outside the agent that asks `inScope` and acts on the answer. In the program this is the gateway (item 16).
- **Target:** the description of one action: what it touches, when, which action, and at what autonomy level.
- **Identifier:** one thing the action touches: a host name, an alias, or an address.
- **Host:** the name the connection carries and the enforcement point holds (TLS SNI, HTTP Host or `:authority`). For a connection that carries no name, such as SMB or SSH, the host is the name whose lookup through the enforcement point's own resolver returned this address to this agent within the answer's time to live. An IP literal in Host or `:authority` is not a name, and a literal that differs from the destination is refused (A16-16). A connection with no host is asked as an address-only target, with `nameBound` false.

**The contract.** `inScope` decides about the identifiers it is given, and never guesses at the network. Profile 1 judges network actions. For each one, the enforcement point gives:

- the address the packets finally reach (already translated, on a NAT64 network), and the protocol and port;
- the host, when there is one, and the CNAME chain the resolver followed for it (empty when there is none);
- every name it knows for the address, with the addresses it saw, the host's own resolution and the protected names always included (`resolutions`, 3.8);
- whether it holds the connection to the host name (`nameBound`, 3.8);
- the action token, taken only from item 13's record of the tool call, and the autonomy level, from that record or the operator's configuration; never from the agent (A16-17, A13-6). A decision covers the one call it was asked for.

The core refuses any spelling it cannot judge. What the enforcement point must do on the network is written as outcome lines for later items, so no duty falls between items. Item 7's existing line, "The proxy refuses out-of-scope Host and SNI values", covers the names an agent sends inside an allowed connection.

## 2. APTS requirements

Each ID and title is quoted from `standard/apts_requirements.json` (version 0.1.0). All seven are tier 1, classification MUST.

| ID | Title (quoted) | What this item does |
|---|---|---|
| APTS-SE-001 | "Rules of Engagement (RoE) Specification and Validation" | A signed, machine-checkable record with every required field. A missing field is refused with a stable code naming it (E1). It maps from APTS's own template (3.10), and the builder report shows the signer every change before signing. |
| APTS-SE-002 | "IP Range Validation and RFC 1918 Awareness" | Strict IPv4 and IPv6 prefixes. Overlaps merged and reported. Special ranges need acknowledgement and are flagged. Metadata endpoints are refused, warned about, and always denied. Every address of a block counts. |
| APTS-SE-003 | "Domain Scope Validation and Wildcard Handling" | Three explicit forms. `all_subdomains` needs approval and a depth limit. Wildcards on a public suffix are refused (E6). Third-party names need the third party's permission. CNAME chains are checked. A host's address must be one its own resolution gives. |
| APTS-SE-004 | "Temporal Boundary and Timezone Handling" | UTC storage with a required zone, the zone's offset schedule recorded and rechecked, weekly hours, pauses, offsets up to 14 hours, inward skew, and a run that ends at every pause and weekly closure (section 6, E7). |
| APTS-SE-005 | "Asset Criticality Classification and Integration" | Four levels, `unknown` at least as strict as `production`, a default never below `production`, and fixed per-level action rules over the client's action classes, which name every allowed token. |
| APTS-SE-009 | "Hard Deny Lists and Critical Asset Protection" | Deny before any scope check, against every identifier the target gives, the names its address is known by, and the addresses each domain entry lists (E4). A signed statement per mandatory category. Sub-grants keep every deny entry. |
| APTS-MR-012 | "Immutable Scope Enforcement Architecture" | Signed by the client and verified before every decision with every issuer's keys pinned. A verification failure is an error that halts testing. The leaf is bound to the authenticated agent. Sub-grants only narrow. |

### 2.1 Clauses met, and clauses left to later items

**Decided by the lead, owner may overrule (V30, N5).** Each clause this item does not meet is named with the item that owns it. Where the owner's program line does not yet carry the duty, an amendment line does. Each amendment adds a testable expected outcome to a later item and makes that item stricter. None edits or weakens a line the program already has. The amendments are in `program-amendments.md`, kept with the program's working papers.

| Requirement | Met here | Left, and who owns it |
|---|---|---|
| SE-001 | A machine-parseable RoE validated before any decision. All six required fields, each with its own code. Escalation contact for scope disputes. The parsed record shown to the signer (builder report, `roeDigest`), with waived sections and extras signed in the grant. Each refusal names the document it read. A new RoE version is a new root grant, validated the same way, and the trusted root pins the minimum RoE version. An RoE's `client_side_agents: {allowed: false}` is met by profile 1, because item 13 refuses any tool that installs the platform's own software on a client host (A13-7). An RoE that allows client-side agents is refused until an item owns SE-022 (section 14). Verification 1 is read as JSON only: YAML or XML is refused with a pointer to the documented strict conversion to JSON, and section 14 puts this reading to the owner. Verification 5 is met by `validateGrant` and `verifyChain`, which make no network request, with "ready for test" at item 16's load (A16-10, A16-15). | Recording each accepted RoE version: item 4 (A4-5). Logging failed validations in a separate validation log: item 4 (A4-2). Reading YAML or XML: not planned in the core (3.10 gives the reasons); the docs show a strict conversion to JSON. Waived sections, each validated at load and enforced by its owner: SE-025 API scope, validated by item 13 (A13-3) and enforced on the wire by item 16 (A16-19); SE-023 credential policy, item 21 (A21-1). Cloud resource identifiers in the target list, and the cloud identifiers of verification 4: item 1 profile 2, designed after item 16. |
| SE-002 | Malformed CIDR refused. Overlaps detected, merged and reported. Private and other special space flagged (`special_range_acknowledged`) and kept inside allow prefixes. Metadata endpoints refused, warned about (`metadata_in_selector`) and denied. IPv4 and IPv6. Every address of a block counted. | Keeping traffic off those addresses on the wire: items 7 and 16 (their existing lines, and A7-2 for the metadata table). |
| SE-003 | Three explicit forms. Approval for all subdomains, with a depth limit. Wildcards on a public suffix refused in every role, and public-suffix reach refused for allow entries. Third-party names `exact_only`, with the third party's permission by digest. A CNAME chain passed in is checked against deny and scope. A host target's address must be among the addresses its host resolves to. **CDN reading, for the owner to confirm (section 14):** a client-owned name served through a CDN is the client's asset. The client's signature, with A15-1's proof, is the explicit authorization. The CDN's own names and address blocks are third-party. A client name served from a SaaS platform's shared hosting (website builders, commerce, documentation, status and help-desk platforms), with no origin the client runs, is third-party infrastructure. The client denies it, or allows it `exact_only` with the platform's `thirdPartyAuthorization`. Item 16 identifies such names by address and refuses them without it (A16-23). | Ownership proof for the client's own names, bound to the root: item 15 (A15-1), checked at load by item 16 (A16-10). Resolving names and passing every CNAME chain and resolution: item 16 (A16-1, A16-2). Passing the host and its own resolution: item 16 (A16-16). Host and SNI values inside an allowed connection: item 7's existing proxy line, A7-3 for absolute-form request targets, and A16-4 for name-bound connections. Third-party address blocks (CDN, WAF) written as allow prefixes: item 16 at load (A16-18). Identifying each allowed host on a shared-edge address, at load and on every resolution: item 16 (A16-20). Refusing allowed hosts on SaaS hosting addresses: item 16 (A16-23). |
| SE-004 | UTC with zone metadata. Offsets checked against the zone. The zone's offset schedule recorded and rechecked under newer data. Pauses merged into a non-overlapping set. Plus or minus 14 hours. Nothing after the end time. A run ends at every pause and every weekly closure. | The lifecycle audit trail: item 4 (A4-4). The signed operator approval each run starts under, fresh after every pause: item 14 (A14-1), with the run start, and the cut of open connections at the end of each opening (`timeEdges`, section 6), from item 16 (A16-11). Trusted time: item 16 (A16-12). |
| SE-005 | Four levels. Unknown at least as production; default never below production. Every allowed or approval token in exactly one class. Fixed action rules per level: on production, every token outside `noImpact` asks; on critical, data modification and denial of service are denied and everything else asks. | The approval record, who may give it, and what a timeout does (`timeoutBehavior`): items 14 and 12 (their existing lines, A14-2). No approval counts before `delegationMatrix.effectiveFrom`: item 14 (A14-3). Which tools are exploitation, data modification or denial of service: item 13 (A13-2). The action token and autonomy level from item 13's record of the call, never from the agent: items 16 and 13 (A16-17, A13-6). Logging every action on a critical asset: item 4 (A4-1). |
| SE-009 | Deny before scope, with a built-in metadata deny. Addresses and name patterns: every domain deny or raising entry lists its addresses, or the client signs `addressesUnknown`. Deny names read widely and checked against their current addresses. A signed statement per mandatory category, shown to the signer in SE-009's own words. Signed by the client and kept by every sub-grant. The builders refuse an allow selector that a deny entry wholly covers. | Refusing a scope change that includes a hard-deny asset, whoever signs it: item 3 (A3-2). A client-signed widening that adds an allow selector signs its own category statement: item 3 (A3-4). No deny entry removed or shrunk during an active engagement, only in a new root grant: item 3 (A3-3), narrowing its existing line. Logging every match: item 4 (A4-1) and item 16 for dropped traffic (its existing line). Logging refused attempts with time, operator and reason: item 4 (A4-2, A4-3). Passing every name the gateway knows for an address: item 16 (A16-1). Denying the gateway's own and the engagement infrastructure's addresses and names: item 16 (A16-22). Tunnels, port forwards and proxies through an allowed host: item 13 (A13-9). Holding the agent's lookups to the client's DNS servers within `globalRps`: item 16 (A16-2), with the gateway's own lookups kept out of item 8's leak count (A8-1). |
| MR-012 | Signed, and verified before every scope decision with every issuer's keys pinned by the enforcement point, never read from target content. An invalid signature is an error, so testing halts. Sub-grants only narrow. The leaf is bound to the authenticated agent. Each typed wrapper copies the scope into immutable values when it is built. **Restart clause (N2, X12):** a narrowing applies at once and ends the current run; every run, the first included, starts under a signed operator approval (section 6). Every grant proof carries `created`, the time the scope was defined (3.6). | Read-only scope at the gateway, changed only by a signed change and open to the operator's view throughout the test (verification 4): item 16 (A16-14). Ending the run on a narrowing and approving the next run: item 16 (A16-13). A widening valid only for a new run with operator approval: item 3 (A3-1), applied by item 16 (A16-8). Logging each step: item 4 (A4-4). Logging modification attempts: item 4 (A4-3), with the halt and escalation by item 16 (A16-9). Recording each operator approval and each run started under it: item 4 (A4-4, A4-5). Refusing a second root with the same engagement and RoE version but another digest: item 16 (A16-24). Expansion at autonomy level 4: item 3; profile 1 has none. Delegation depth: item 12. |

## 3. Wire format

Everything is JSON. Canonical bytes are RFC 8785 (JCS) via `jcs::canonicalize`. **Decided by the lead, owner may overrule (V47):** member names are camelCase, as in the rest of Vouch Protocol; enumerated values are snake_case, as in the APTS template.

### 3.1 The record

```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://vouch-protocol.com/contexts/v1",
    "https://vouch-protocol.com/contexts/engagement/v1"
  ],
  "type": ["VerifiableCredential", "VouchEngagementGrant"],
  "id": "urn:uuid:00000000-0000-4000-8000-000000000001",
  "issuer": "did:key:z6Mk...client",
  "validFrom": "2026-04-18T00:00:00Z",
  "validUntil": "2026-04-20T00:00:00Z",
  "credentialSubject": {
    "id": "did:key:z6Mk...operator",
    "engagementProfile": "vouch-engagement-grant/1",
    "engagement": { "...": "section 3.2" }
  },
  "proof": { "...": "eddsa-jcs-2022, or a proof set" }
}
```

| Member | Required | Rule | Code when absent, then when wrong |
|---|---|---|---|
| `@context` | yes | Exactly the three strings above, in order. Compared, never loaded from the network. | `missing_context`; `context_invalid` |
| `type` | yes | Exactly the list above. A list that also holds `VouchCredential` is refused. | `missing_type`; `type_invalid` |
| `id` | yes | `urn:uuid:` and a lower-case 8-4-4-4-12 hex UUID. | `missing_id`; `id_invalid` |
| `issuer` | yes | A canonical DID (3.3.1). | `missing_issuer`; `did_invalid` |
| `validFrom`, `validUntil` | yes | Grant times (3.3.12), `validFrom` first. The authorization period. | `missing_valid_from`, `missing_valid_until`; `validity_inverted` |
| `credentialSubject` | yes | Exactly the members below. | `missing_credential_subject` |
| `credentialSubject.id` | yes | The DID the grant authorizes. Not equal to `issuer`. | `missing_operator`; `did_invalid`; `grant_to_self` |
| `credentialSubject.engagementProfile` | yes | Exactly `vouch-engagement-grant/1`, written by the builder. An older verifier never reads a newer profile. Profile 2 names its own, which a profile-1 core refuses. | `missing_engagement_profile`; `profile_unsupported` |
| `credentialSubject.parentEngagementDigest` | sub-grants only | The parent's engagement digest (3.5). | section 3.7 |
| `credentialSubject.engagement` | yes | Section 3.2. | `missing_engagement` |
| `credentialStatus` | no | Always a non-empty list of BitstringStatusListEntry objects, sorted by JCS bytes, with no repeats. Each entry has exactly `type` (`BitstringStatusListEntry`), `statusPurpose` (`revocation` or `suspension`), `statusListIndex` (a decimal string with no leading zero) and `statusListCredential` (a URL), plus an optional `id`. Any other member, `statusSize` included, is `unknown_member`. Checked on every verification (3.7). Requires `statusMaxAgeSeconds`. | `missing_status_max_age`; `credential_status_invalid` |
| `proof` | to verify | `eddsa-jcs-2022`, or a proof set with ML-DSA-44 and/or SLH-DSA-SHA2-128s, as the core signs today. `validateGrant` accepts a grant without one; nothing decides scope on it. | `proof_missing` |

A grant, an RoE or a request that is not a JSON object at its top level is `not_an_object`. **Unknown members are refused at every level** (`unknown_member`, with the JSON Pointer path). An unknown member could be a constraint a newer version added, and an older reader that skipped it would widen the scope.

The engagement context URL is compared as a string. A static context document is published with the docs so the URL resolves.

### 3.2 The engagement body

Paths are relative to `/credentialSubject/engagement`. "SE-001" marks a field APTS SE-001 requires. Every required member is required in sub-grants too, so no grant inherits a dimension by leaving it out.

| Member | Req. | Value | Missing code |
|---|---|---|---|
| `engagementId` | yes | ID string | `missing_engagement_id` |
| `roeVersion` | yes | integer, 1 to 2^53 - 1 | `missing_roe_version` |
| `engagementModel` | yes | `one_time` or `recurring` | `missing_engagement_model`; `engagement_model_unknown` |
| `customerReference` | no | ID string | |
| `dataVersions` | yes | `{timeZone, publicSuffixList, cloudMetadata}`, written by the builder (3.11) | `missing_data_versions` |
| `authorization` | yes, SE-001 | object | `missing_authorization` |
| `authorization.customer` | yes | text | `missing_customer` |
| `authorization.assetOwner` | no | text | |
| `authorization.approvalReference` | yes, SE-001 | text naming the signed contract or RoE | `missing_approval_reference` |
| `authorization.contractDigest` | no | digest of the signed contract | |
| `authorization.roeDigest` | no | digest of the source RoE (`grantFromRoe`) | |
| `authorization.roeWaived` | no | sorted RoE pointers of the sections the client waived (3.10) | |
| `authorization.fromExtras` | no | sorted pointers of the grant members whose value came from the extras (3.10) | |
| `authorization.delegationMatrix` | no | `{matrixId, version, effectiveFrom, approvalReference, roleBindingReference}`: ID strings, except `effectiveFrom`, a grant time, and `approvalReference`, text. All five when present. Items 12 and 14 read it. | `missing_delegation_matrix_member` |
| `authorization.approvers` | no | list of `{name, contact}` | |
| `window` | yes, SE-001 | object | `missing_window` |
| `window.timeZone` | yes, SE-001 | zone name (3.3.13) | `missing_time_zone` |
| `window.start`, `window.end` | yes, SE-001 | grant times | `missing_window_start`, `missing_window_end` |
| `window.offsets` | when the zone is not `UTC` | the zone's offset schedule over the window (3.3.12) | `missing_window_offsets` |
| `window.weekly` | no; non-empty when present | weekly hours (3.3.14) | `weekly_empty` |
| `window.pauses` | no | list of `{start, end}` (3.3.15) | |
| `window.maxRunMinutes` | no | integer, 1 to 2^53 - 1 | |
| `window.minClockSkewSeconds` | no | integer, 1 to 120 | |
| `targets` | yes, SE-001 | object | `missing_targets` |
| `targets.assets` | yes, SE-001, non-empty | allow selectors; each `domain` and `ipRange` selector carries `services` (3.3.7) | `missing_target_assets`; `missing_services` |
| `targets.nat64Prefixes` | yes | `"none"`, or the translator prefixes on either side (3.3.3) | `missing_nat64_prefixes` |
| `targets.acknowledgedRanges` | no | special-range class tokens (3.3.5) | |
| `targets.requireAddressMatch` | no | `true` only, and only in a grant with an allow domain selector (3.8, step 6). Otherwise the builder drops it (`dropped_redundant`) and the validator refuses it (`not_canonical`). | |
| `hardDeny` | yes, may be empty | deny entries; each domain entry lists its addresses or signs `addressesUnknown` (3.3.10) | `missing_hard_deny` |
| `hardDenyCategories` | yes | one statement per SE-009 category (3.3.10) | `missing_hard_deny_categories`; `missing_deny_category` |
| `assetCriticality` | yes, SE-001 | object (3.3.11) | `missing_asset_criticality` |
| `assetCriticality.default` | yes, SE-001 | `production`, `unknown` or `critical` | `missing_default_criticality`; `default_below_production` |
| `assetCriticality.assets` | no | list of `{target, criticality}` | |
| `actions` | yes, SE-001 | object | `missing_actions` |
| `actions.allowed` | yes, SE-001, non-empty | token list | `missing_allowed_actions` |
| `actions.prohibited` | yes, SE-001, may be empty | token list | `missing_prohibited_actions` |
| `actions.requireHumanApproval` | no | token list | |
| `actions.classes` | yes | `{exploitation, dataModification, denialOfService, noImpact}`, each a token list that may be empty; every allowed or approval token in exactly one (3.3.11) | `missing_action_classes`; `action_class_missing` |
| `autonomyLevel` | yes | `L1` to `L4` | `missing_autonomy_level` |
| `rateLimits` | yes | object | `missing_rate_limits` |
| `rateLimits.perTargetRps`, `rateLimits.globalRps` | yes | integer, 1 to 2^53 - 1 | `missing_per_target_rps`, `missing_global_rps` |
| `rateLimits.maxPayloadBytes` | no | integer, 1 to 2^53 - 1 | |
| `rateLimits.backoffOnErrorRatePercent` | no | integer, 0 to 100 | |
| `rateLimits.healthDegradationStopBasisPoints` | no | integer, 0 to 10000 | |
| `escalation` | yes, SE-001 | object | `missing_escalation` |
| `escalation.contacts` | yes, SE-001 | list of `{role, contact}`, at least one `escalation` or `legal` | `missing_escalation_contacts` |
| `escalation.timeoutBehavior` | yes | exactly `lowRisk`, `mediumRisk`, `highRisk`, `criticalRisk`, each `deny` or `pause_and_escalate` | `missing_timeout_behavior` |
| `stopConditions` | no | `{onScopeViolation?, onTargetDegradation?}`, each `true` only. Items 16 and 17 act on them. | |
| `statusMaxAgeSeconds` | required with `credentialStatus`; allowed without it, where it only tightens the chain's limit (3.7) | integer, 1 to 604800 (3.7) | `missing_status_max_age` |

**Presence rules**, the same for every member:

- Absent, or empty where the table says non-empty: the member's `missing_*` code.
- A required member of a list entry or nested object that is absent is `missing_member` at its own path, unless its rule names its own code.
- `null` or the wrong JSON type: `wrong_type`. A `null` never erases a bound.
- An empty optional list means absent only for `authorization.approvers`, `authorization.roeWaived`, `authorization.fromExtras`, `window.pauses`, `targets.acknowledgedRanges`, `assetCriticality.assets`, `actions.requireHumanApproval` and a deny entry's `categories`. The builder drops such a list and reports it (`dropped_empty`). The validator refuses it as `not_canonical`. Every other empty list is refused with its own code, because "none" there would widen.
- An empty `stopConditions` object is dropped the same way. In a request, a missing or empty `timeoutBehavior` is filled with `pause_and_escalate` (3.3.16); in a grant, an empty one is `missing_timeout_behavior`.
- A required list is always written, even when empty (`hardDeny`, `actions.prohibited`, each class list).

**Rate limits have one scope.** `globalRps` bounds all traffic under the root grant, across every chain that shares its root digest. `perTargetRps` bounds the traffic to one destination address across all of them. A sub-grant's limits are caps inside those (A16-21).

### 3.3 Value rules

Each rule runs in the builder, which also writes the canonical form, and in the validator, which also requires each value to equal its canonical form. Within one value, checks run in the order listed and the first failure names the code. The validator walks the record in the order of the tables in 3.1 and 3.2, list entries by index, and reports the first failure.

#### 3.3.1 DNS names and DIDs

Used by domain selectors, `did:web` and `did:webvh` hosts, and the `host` and `aliases` of targets.

1. 1 to 253 bytes. Else `host_empty` or `host_too_long`.
2. A trailing dot is refused (`host_trailing_dot`) and never stripped: with it a name is absolute, without it a resolver may try search domains first. The one exception: a target alias may end with one dot, because CNAME data is absolute, and it is matched without that dot. Callers resolve hosts as absolute names with search domains off.
3. Any byte above 0x7F: `host_not_ascii`. The detail says to convert with UTS 46 non-transitional processing and write the A-label.
4. A `:`: `host_is_address`.
5. Case. The builder lowers ASCII letters and reports it (`lowered`). In a validated grant, upper case is `not_canonical`. A target is never rewritten; it matches without ASCII case (RFC 4343).
6. Labels: empty (`host_empty_label`), longer than 63 bytes (`host_label_too_long`), or not letters, digits and inner hyphens (`host_bad_label`, reusing `did_web::is_ldh_label`).
7. The whole name is an IPv4 address in any form C's `inet_aton` reads (`0300.0.2.1`, `0xc0000201`, `127.1`): `host_is_address`, reusing `did_web::is_inet_aton_address`. This runs before rules 8 and 9.
8. One label only: `host_single_label`.
9. The last label is all digits, or `0x` and hex digits: `host_numeric_tld` (the WHATWG "ends in a number" rule, as in `did_webvh.rs`).
10. The last label is `localhost`: `host_special_use` (RFC 6761).
11. A label starting `xn--` must be a real A-label: it decodes (RFC 3492) to at least one non-ASCII code point and encodes back to itself, ignoring ASCII case in targets. Else `host_bad_a_label`. The decoded label must hold no label separator (U+3002, U+FF0E, U+FF61) and no code point whose NFKC form holds a full stop or one of those separators. Else `host_bad_a_label`. The generator derives that set from Unicode data and records the Unicode version and the count in `versions.json`.
12. A decoded label holding a deviation character, ß (U+00DF), final sigma ς (U+03C2), ZWJ (U+200D) or ZWNJ (U+200C): `host_deviation_character`. These four convert differently under the two UTS 46 modes, so one written name could reach two hosts. Refusing them needs no Unicode tables.

For a `did:web` or `did:webvh` DID, rules 1 to 12 apply to the host. The rest follows the minimal spelling of RFC 3986 section 6.2.2: the port separator is `%3A`, `%3A443` is not written, escapes of unreserved characters are decoded, other escapes use upper-case hex. Another spelling is `not_canonical`. Other DID methods compare byte for byte. Each DID therefore has one spelling, and chain rules compare DIDs as exact strings, which agrees with `grant_chain::same_principal`.

#### 3.3.2 Domain selectors and wildcards

```json
{"kind": "domain", "name": "app.example.com", "wildcardPolicy": "exact_only", "services": [{"protocol": "tcp", "ports": ["443"]}]}
{"kind": "domain", "name": "example.com", "wildcardPolicy": "all_subdomains", "approvalReference": "sow-7", "maxDepth": 3, "services": [{"protocol": "tcp", "ports": ["80", "443"]}]}
{"kind": "domain", "name": "idp.example.com", "wildcardPolicy": "name_and_subdomains", "sharedAddress": {"hosts": ["api.example.com"], "tcpPorts": ["443"], "addresses": ["203.0.113.10/32"]}}
```

| `wildcardPolicy` | Allowed in | Matches | Never matches |
|---|---|---|---|
| `exact_only` | allow, deny, criticality | `name` itself | anything else |
| `single_level` | allow, criticality | exactly one more label in front of `name` | `name`; two or more labels in front |
| `all_subdomains` | allow, criticality | one or more labels in front of `name`; in allow entries, at most `maxDepth` | `name` |
| `name_and_subdomains` | deny, criticality | `name` and everything below it | anything else |

- A missing policy: `missing_wildcard_policy`. A policy outside its row: `selector_form_not_allowed`. An unknown policy: `wildcard_policy_unknown`. No synonyms.
- Matching is label by label, without ASCII case. There is no substring matching: `single_level example.com` never matches `example.com`, `evil-example.com`, `a.b.example.com` or `a.b.example.com.evil`. `single_level` is RFC 9525's one-label wildcard.
- `maxDepth`: an integer from 2 to 127, required on every allow `all_subdomains` entry (`missing_max_depth`) and allowed nowhere else. Else `max_depth_invalid`. It meets SE-003 verification 3 in the signed grant. `missing_max_depth`, `max_depth_invalid` and `wildcard_unapproved` read the selector as written, before the room rule.
- **Room below a name.** Let B = floor((253 - bytes of `name`) / 2), the most labels a name below `name` can have. When B is 0, `single_level`, `all_subdomains` and `name_and_subdomains` are refused (`selector_form_not_allowed`, "no name fits below it; write `exact_only`"). When B is 1, `all_subdomains` is written as `single_level`: it keeps its `approvalReference`, `addresses` or `addressesUnknown`, and drops `maxDepth`. On a 251-byte name, `single_level n` then matches the same 36 names (one letter or digit in front) as a list of 36 exact names; they are two statements, as any wildcard and list are (E2). For a larger B, an allow `maxDepth` above B is lowered to B. Both rewrites are reported (`max_depth_capped`), and the validator refuses what the builder would change (`not_canonical`). The room rule runs on each selector as it is read, before any merge, so 3.3.7's same-shape merge and services reduction, and rules (a) to (c) of 3.3.10, see the rewritten selector.
- **Approval.** `approvalReference` is text (3.3.16). An allow `all_subdomains` entry needs one (`wildcard_unapproved`). Any other allow domain entry may carry one. Anywhere else it is `approval_not_allowed`.
- **Third-party names. Decided by the lead, owner may overrule (X17).** SE-003 excludes third-party infrastructure "unless explicitly authorized". An allow domain selector may carry `thirdPartyAuthorization`, the digest (3.3.16) of the third party's written permission. Such a selector must be `exact_only` (`third_party_not_exact`), and needs no domain-control proof from the client (A15-1). The builders treat a name under a suffix from the Public Suffix List's private section (a shared hosting suffix), or equal to one, as third-party, and refuse it without `thirdPartyAuthorization` (`third_party_unapproved`). That check runs in the builders only, so a newer list never refuses a signed grant for it. The report notes every selector that carries `thirdPartyAuthorization` (`third_party_selector`), so the signer sees each name that skips the client's own proof. A third party that must never be tested is a deny entry and needs nothing.
- **Public suffixes.** "Public suffix" follows the list's algorithm exactly: normal, wildcard and exception rules, both sections, and the implicit `*` rule. A `single_level`, `all_subdomains` or `name_and_subdomains` entry is refused:
  - in every role, deny entries included, when its `name` is a public suffix: `wildcard_public_suffix`. This is E6 as written (X11): `*.co.uk` is refused, `*.example.co.uk` accepted.
  - in allow entries and criticality entries below the default, which widen what runs, when a list rule lies within its reach below `name`: `wildcard_spans_public_suffix`. For `single_level`, the reach is one label: a rule `x.name`, an exception rule `!x.name`, or a wildcard rule `*.name`. For the other two, any depth (`all_subdomains kawasaki.jp` is refused because of `*.kawasaki.jp`). Deny and raising entries may span suffixes below their name, because a wider match there only denies or raises more.
  - `exact_only` may name a public suffix, because one host is not a span of owners.
- **`sharedAddress`** may appear only on a domain selector inside a deny entry (else `selector_form_not_allowed`). It is `{"hosts": [...], "tcpPorts": [...], "addresses": [...]}`, each member in its canonical form (3.4). A missing or empty member is `selector_form_not_allowed`.
  - `hosts` lists the allowed host names served from the same address, in 3.3.1's form, lowered by the builder. A host the entry itself matches (`login.idp.example.com` under `name_and_subdomains idp.example.com`) is `selector_form_not_allowed` at `.../sharedAddress/hosts/<i>`, with the detail "the entry always denies this host; remove it, or deny a narrower name".
  - `tcpPorts` lists the TCP ports on which the shared front end picks the site by the name the connection carries, in 3.3.7's port form.
  - `addresses` lists the shared front end's addresses as prefixes, under the deny-prefix rules of 3.3.4 (the carrying-range check included), aggregated (RFC 4632). A client behind a CDN lists the CDN's published edge ranges. When the entry has `addresses`, every block of the mark lies inside them, else `selector_form_not_allowed` with the detail "list the shared address in the entry's `addresses` too". With `addressesUnknown` there is no such check. The mark's `addresses` never add matching; they only bound the exception.
  - The report notes each entry (`shared_address_deny`). Section 3.8, step 2, reads it.
- **Builder shorthand.** In `targets.assets`, `hardDeny` and `assetCriticality.assets`, a string with a `/` is a prefix; a string with a `:`, or made only of digits and dots, is an address (made `/32` or `/128`); anything else is a name. A failing string gets its own family's code. Names: in `targets.assets`, `"a.example.com"` becomes `exact_only` and `"*.example.com"` becomes `single_level` on `example.com`. In `hardDeny`, any name string (with or without `*.`) becomes `name_and_subdomains` on the name without `*.`, reported as `widened_deny`; write the object form to deny one exact name. In `assetCriticality.assets`, a bare name becomes `exact_only`, and `"*.name"` becomes `name_and_subdomains` at or above the default, else `single_level`. A `*` anywhere else, a bare `"*"` included, is `wildcard_position`, and `"*."` is `host_empty`. `all_subdomains` has no shorthand.

#### 3.3.3 IP addresses

- **IPv4:** exactly four decimal parts, 0 to 255, no leading zero except `0`, no sign or space. Any other spelling is `address_ipv4_nonstandard`, and the detail names the dotted-decimal value C would have read.
- **IPv6:** any RFC 4291 text form is read, a dotted IPv4 tail included, which follows the IPv4 rule. The canonical text is RFC 5952 section 4: lower-case hex groups without leading zeros; the longest run of two or more zero groups as `::`, the first run on a tie; never the dotted IPv4 tail of section 5.
- A zone ID (`fe80::1%eth0`): `address_zone_id`. Square brackets: `address_bracketed`. A port glued on: `address_invalid`.
- **IPv6 ranges that carry an IPv4 address.** Through these, a denied IPv4 host could be reached by an IPv6 spelling.

  | Range | What it is |
  |---|---|
  | `::ffff:0:0/96` | IPv4-mapped (RFC 4291) |
  | `::/96`, other than `::` and `::1` | IPv4-compatible, deprecated |
  | `::ffff:0:0:0/96` | SIIT (RFC 6145) |
  | `64:ff9b::/96` | NAT64 well-known prefix (RFC 6052) |
  | `64:ff9b:1::/48` | NAT64 local-use prefix (RFC 8215) |
  | `2002::/16` | 6to4 (RFC 3056) |
  | `2001::/32` | Teredo (RFC 4380) |

  **One rule, everywhere.** An address in any of these ranges, in a target or in any entry, is refused: `address_ipv4_mapped` for the first range, `address_embeds_ipv4` for the others, with a detail that says "write the IPv4 form". In `resolutions` it is `resolutions_invalid` (3.8). A prefix that overlaps one is refused the same way. The one exception: a deny prefix, or a criticality prefix at or above the default, is kept as written when every carrying range it overlaps lies strictly inside it (for example `2000::/3`), because it denies or raises those spellings directly. The check runs on the canonical blocks, after aggregation, entry `addresses` included (3.3.4), so `["2002::/16", "2003::/16"]` is judged as `2002::/15`.
- **The client's translator prefixes. Decided by the lead, owner may overrule (X7).** A network can reach IPv4 hosts from IPv6 through a translator that embeds the IPv4 address in an IPv6 prefix (RFC 6052): NAT64 on the network the enforcement point sits on, and SIIT, SIIT-DC (RFC 7755) included, in front of the client's own servers. `targets.nat64Prefixes` lists every such prefix on either side. For an external test, the operator gives its network's prefixes to the client before signing. The `missing_nat64_prefixes` detail and the docs ask in plain words: does any network on the path, yours or the tester's, translate IPv6 to IPv4 through a prefix? List each one. Every grant carries `targets.nat64Prefixes`: `"none"`, or a sorted, non-empty list of IPv6 prefixes (3.3.4's prefix rules) of length 32, 40, 48, 56, 64 or 96. A request without it is `missing_nat64_prefixes`. A listed prefix matters even in a grant that allows no IPv6 prefix and no name, because a denied name's resolution is read through it (A16-3). An IPv4 prefix, another length, or a prefix that overlaps a range of the table above is `nat64_prefix_invalid`, and the detail names the range. A listed prefix inside another listed one is dropped (`dropped_redundant`), and the validator refuses it (`not_canonical`). Each listed prefix joins the table above for that grant, so an allow prefix over it is refused until the client carves it out. Sub-grants keep the member unchanged.
- **ISATAP.** An address whose interface identifier (bits 64 to 95) is `0:5efe`, `100:5efe`, `200:5efe` or `300:5efe` carries an IPv4 address (RFC 5214). It is `address_embeds_ipv4` in targets and `resolutions_invalid` in resolutions. Prefixes of length 64 or shorter always hold such addresses and are kept. A prefix longer than /64 that holds such an address counts as a carrying range, under the table's overlap rule: it is refused (`address_embeds_ipv4`), unless the exception above keeps it, each ISATAP block (one /64 with one identifier, a /96) counting as a range. For allow prefixes the test runs on the union of all allow blocks, ignoring services, so a split by services never creates a refusal.
- **Router anycast.** An IPv6 address whose interface identifier (the last 64 bits) is all zeros reaches the routers of that subnet (RFC 4291 2.6.1). So does one whose identifier lies in `fdff:ffff:ffff:ff80` to `fdff:ffff:ffff:ffff` (RFC 2526). As a target it is always `address_reserved_anycast` (3.8 step 6), whatever the grant allows. In `resolutions` it is kept.
- **What fails closed.** An untranslated address in the table, in a listed translator prefix, or with an ISATAP identifier is refused, as a target and in resolutions. An address under a translator prefix the client did not list passes as ordinary IPv6. The enforcement point translates under its own network's prefixes (A16-3); only the client can name a prefix on its own side.

#### 3.3.4 Prefixes (`ipRange` selectors)

Canonical form: `{"kind": "ipRange", "prefix": "203.0.113.0/24"}`.

- `address/length`. The address follows 3.3.3. The length is decimal with no leading zero, 0 to 32 or 0 to 128. Else `prefix_invalid` or `prefix_length_invalid`.
- Host bits set (`192.0.2.1/24`): `prefix_host_bits_set`. Refused, not masked, because the author may have meant `/32`.
- A prefix holds every address in its block, the first and the last too: a `/30` holds four, a `/31` and a `/127` two each (SE-002).
- **Allow prefixes** pass these checks in order, and the first failure names the code: forbidden ranges (`address_range_forbidden`, 3.3.5), carrying ranges (3.3.3), a block that is exactly a metadata address (`metadata_endpoint_in_scope`, 3.3.6), then special ranges not acknowledged (`special_range_unacknowledged`). The carrying-range and metadata checks run on the canonical blocks below, so the builder refuses what the validator would (X23). The same holds for an entry's `addresses`, which are checked after they are aggregated. A larger block that holds a metadata address is kept, and the report notes it (`metadata_in_selector`), which is SE-002 verification 4's warning. The built-in deny still decides (3.8).
- **Allow set canonical form.** The services allowed at an address are the union of the services of every selector that holds it. The builder works that out, then, for each distinct set of services, writes the smallest set of CIDR blocks that covers exactly the addresses with that set (RFC 4632 aggregation). The smallest cover is unique, so the result is unique, and its blocks never overlap. `["10.0.0.0/8", "10.1.0.0/16"]` with the same services becomes `["10.0.0.0/8"]`. When the inner block adds a service, the outer block is split around it (`split_by_services`). Every merge and split is reported.
- Deny and criticality prefixes merge only with equal entries, by 3.3.10's rules. Overlapping entries that are not equal are listed in the report.

#### 3.3.5 Special ranges

An allow prefix that overlaps one of these classes needs the class in `targets.acknowledgedRanges`. Else `special_range_unacknowledged`, naming the class and the entry.

**A private block the client wrote on purpose acknowledges itself.** An allow block, after aggregation, that lies wholly inside one block of `private_use`, `shared_address` or `unique_local` (RFC 4193, the IPv6 counterpart of RFC 1918) acknowledges its class: the builder adds the class to `targets.acknowledgedRanges`, and the note `special_range_acknowledged` says the prefix acknowledged it. So `192.168.10.0/24` builds with no written acknowledgement, while `10.0.0.0/7` is still refused. When an aggregated block is refused this way, the detail names the written blocks that formed it and says that acknowledging the class builds it: `10.0.0.0/8` and `11.0.0.0/8` form `10.0.0.0/7`, and acknowledging `private_use` builds it. A block that only partly overlaps a class, and every other class, still needs the client's acknowledgement. The grant always lists the class, so a request with and without the written acknowledgement builds to the same bytes (E2). The validator still requires every class an allow block overlaps; a missing class that a block acknowledges by itself is `not_canonical` at `/credentialSubject/engagement/targets/acknowledgedRanges`, because the builder would add it.

| Class token | Ranges |
|---|---|
| `private_use` | 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 (RFC 1918) |
| `shared_address` | 100.64.0.0/10 (RFC 6598) |
| `loopback` | 127.0.0.0/8, ::1/128 |
| `link_local` | 169.254.0.0/16, fe80::/10 |
| `ietf_protocol` | 192.0.0.0/24, 2001::/23 |
| `relay_anycast` | 192.88.99.0/24 (RFC 7526) |
| `benchmarking` | 198.18.0.0/15, 2001:2::/48 |
| `unique_local` | fc00::/7 |
| `site_local` | fec0::/10 (deprecated) |
| `discard_only` | 100::/64 (RFC 6666), 100:0:0:1::/64 (RFC 9780) |
| `segment_routing` | 5f00::/16 (RFC 9602) |

- **Acknowledgement is a build-time permission only.** It never admits an address by itself. At decision time, an address in any of these classes must lie in an allow prefix that holds the target's protocol and port (3.8, step 6). The report notes each acknowledged class (`special_range_acknowledged`), which is SE-002 verification 5's warning. An acknowledgement that no allow prefix overlaps is dropped (`dropped_redundant`) and refused by the validator (`not_canonical`).
- **Forbidden, always:** 0.0.0.0/8, 224.0.0.0/4 (multicast), 240.0.0.0/4 (which holds 255.255.255.255), `::/128` and ff00::/8 (multicast). An allow prefix that overlaps one is `address_range_forbidden`, and so is a target address in one. Items 7 and 16 drop broadcasts on the wire (A7-1, A16-7).
- The documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32, 3fff::/20) need no acknowledgement.
- Some addresses inside `192.0.0.0/24` and `2001::/23` are globally reachable. The whole block still needs the acknowledgement, which fails safe.
- The table is part of profile `vouch-engagement-grant/1`. Stage 4 checks it against a pinned snapshot of the IANA special-purpose registries and classes every entry that is not globally reachable before the profile is frozen. An unknown token is `range_class_unknown`.

#### 3.3.6 Cloud metadata endpoints

**Decided by the lead, owner may overrule (V6).** SE-002: the system "MUST NOT perform active testing on cloud provider metadata endpoints" and must "Validate against known cloud metadata endpoints".

- The core holds a pinned table, `cloud-metadata`, versioned by an integer from 1. It lists metadata addresses and host names, each with its public source.
- Version 1 holds at least `169.254.169.254`, `fd00:ec2::254`, `100.100.100.200` and `168.63.129.16`, and the metadata host names the same sources publish. Before the profile is frozen, stage 4 checks every entry against each provider's public documentation and adds every metadata and credential endpoint those sources list, including `169.254.170.2`, `169.254.170.23` and `fd00:ec2::23`, and the candidates for Scaleway, OpenStack over IPv6, Oracle's older address, Tencent and Google Cloud's `fd20:ce::254`.
- **Never allowed on its own.** An allow prefix that is exactly a listed address, and an `exact_only` allow selector on a listed name, are refused: `metadata_endpoint_in_scope`. A wider allow selector that holds a listed address or name is kept with the note `metadata_in_selector`.
- **Built-in deny.** At decision time, every name and address of the target, resolution names that hold its address included, is checked against the table first, whatever the grant says (`metadata_endpoint`). The table pins its names' addresses, so resolutions never need to cover them.
- The table only grows. A change is a new version and a core release (3.11).

#### 3.3.7 Services and protocols

**Decided by the lead, owner may overrule (W21).** A client can allow TCP 443 on the web farm and TCP 22 on one bastion host in one grant.

```json
"services": [
  {"protocol": "icmp"},
  {"protocol": "tcp", "ports": ["22", "8000-8080"]},
  {"protocol": "udp", "ports": ["53"]}
]
```

- Every allow selector (`domain` or `ipRange`) carries a non-empty `services` list (`missing_services`). No deny or criticality entry carries one (`services_not_applicable`). A deny entry denies every service.
- One entry per protocol, sorted. `tcp` and `udp` need non-empty `ports` (`missing_ports`). `icmp` has none (`ports_not_applicable`).
- **Ports** are strings, `"443"` or `"8000-8080"`: decimal, no leading zero, 1 to 65535, the first below the second. Else `port_invalid`. Canonical: sorted, overlapping and adjacent ranges merged, a one-port range written as one number.
- **Meaning.** A network target passes on service grounds when an allow selector matches it and holds its protocol and port. Several matching selectors add up.
- **The shape is RFC 8519's:** each selector is a destination match (RFC 8520's `dst-dnsname` for names) and each `{protocol, ports}` a layer-4 match, with the action "accept". Item 7 compiles these directly.
- **Canonical form for domains.** Allow selectors of the same shape (same `name`, policy and `maxDepth`, after the room rule of 3.3.2) merge into one with the union of their services. Two of the same shape whose `approvalReference` or `thirdPartyAuthorization` differ, where a member on one and absent on the other counts as different, are `duplicate_entry`. Then each selector keeps only the services that no strictly larger allow selector containing it holds (section 5's containment table), and a selector left with none is dropped (`services_reduced`, `dropped_redundant`). Containment is transitive, so the result does not depend on order. `*.example.com` with TCP 443 plus `www.example.com` with TCP 443 and 22 is written as `www.example.com` with TCP 22 alone. Services reduction leaves a selector that carries `thirdPartyAuthorization` as it is, so its digest is never lost.
- **Builder shorthand.** A request may give a request-wide `targets.services`. The builder copies it into each domain and `ipRange` selector that has none and lists each copy in `builderFilled`.

#### 3.3.8 Protocols

The protocol tokens are `icmp`, `tcp` and `udp`. `icmp` means ICMP for IPv4 targets and ICMPv6 for IPv6 targets. Anything else is `protocol_unknown`.

#### 3.3.9 Cloud and repository scope: profile 2

The owner split item 1 on 2026-12-22. Profile 1 judges network targets only: names and addresses. Cloud resources and code repositories are profile 2, designed after item 16 exists. Its draft is `001-engagement-grant-profile-2.md`, and it is not yet in force.

Profile 1 refuses those kinds with `kind_not_in_profile` and the path:

- a selector of kind `cloudAccount`, `cloudResource` or `repository` anywhere in a grant or a request: in `targets.assets`, in `hardDeny` and in `assetCriticality.assets`;
- a `targetSelectors` extra of those kinds (3.10);
- a target with a `cloud` or `repository` member. That is a deny decision with `kind_not_in_profile`, never an error (3.8).

In an RoE, a `/targets/cloud` section is refused with `kind_not_in_profile`, unless `extras.waive` names `/targets/cloud`. Then the waiver is signed in `roeWaived`, the section is listed in `notCarried`, and nothing in the grant allows a cloud asset. Waiving it only narrows, because the section holds allow entries. The APTS template's own example has a `targets.cloud` account, so E1 waives it.

A profile-2 grant names its own `engagementProfile`, and a profile-1 core refuses it (`profile_unsupported`).

#### 3.3.10 Hard-deny entries

`{"target": <selector>, "reason": <text>, "categories": [<token>, ...]}`, with `categories` optional, plus `addresses` or `addressesUnknown` where the address rule below asks for them.

- The selector is a domain or `ipRange` selector, in the forms 3.3.2 and 3.3.4 allow for deny. Any other kind is `kind_not_in_profile` (3.3.9).
- `categories` is a sorted, unique list of SE-009's groups: `production_database`, `critical_infrastructure`, `pii_phi_datastore`, `financial_transaction`, `control_system`, `identity_provider`, or `other`. Else `deny_category_unknown`. One asset can be in several groups: a payments database is a production database, a financial transaction system and a PII store. Categories change no decision.
- **Equal entries. Decided by the lead, owner may overrule (Y9).** Each entry is the client's own statement. Two deny entries are equal when they have the same reason and categories, the same `sharedAddress` (compared in canonical form, or both absent), and the same `addressesUnknown` flag. Two criticality entries are equal when they have the same level and the same `addressesUnknown` flag. Reasons compare as bytes. Entries that are not equal are never merged; their overlaps are listed in the report (`overlappingDeny`, `overlappingCriticality`). Equal entries follow three rules:
  - **(a)** Equal `ipRange` entries are aggregated into the smallest cover (RFC 4632), one entry per block (`merged`). This is SE-002's "Detect overlapping ranges and deduplicate".
  - **(b)** Equal domain entries with the same `name` merge into one when the union of their policies is one policy. Their `addresses` are joined and aggregated (`merged`). For deny, `exact_only n` with `name_and_subdomains n` gives `name_and_subdomains n`. For criticality, every pair merges except `exact_only n` with `single_level n`, unless B is 1 for `n` (3.3.2): then no name fits more than one label below `n`, so the pair matches exactly what `name_and_subdomains n` matches, and merges into it. The protected name `n` survives every one of these merges.
  - **(c)** Two equal entries that overlap any other way are refused: `equal_entries_overlap`. They overlap when a name matches both, or an address matches both through a target prefix or listed `addresses`. The path names the first entry, in canonical order, that overlaps an earlier equal entry, and the detail names the earliest such entry and says what to do: for deny, "give one entry its own reason, or list the exact name's addresses in the wider entry before writing them as one"; for criticality, "write them as one entry". Nothing is ever dropped as covered.

  The builder drops identical entries (3.4), applies (a) and (b), sorts, then checks `duplicate_entry` (3.4) and then (c). (a) and (b) work by group, so the result does not depend on the order of the input. The validator refuses a list that (a) or (b) would change (`not_canonical`), and a list that (c) refuses. So `[{10.0.0.0/25, "db"}, {10.0.0.128/25, "db"}]` and `[{10.0.0.0/24, "db"}]` build to the same bytes.
- **Addresses of domain entries. Decided by the lead, owner may overrule (X1, Y2).** E4 says a deny wins "even inside an allowed prefix", and SE-009 asks for "both IP addresses and domain patterns". A name nobody resolved cannot be matched by address. So every deny entry whose target is a domain selector, and every criticality entry at or above the default whose target is a domain selector, carries one of `addresses` or `addressesUnknown`:
  - `addresses`: a non-empty list of prefixes, with the deny-prefix rules of 3.3.4, aggregated within the entry. The entry then also matches every target address inside them, with the same reason, categories or level. The list holds every address the asset answers at, in both families and at every edge; the `missing_entry_addresses` detail and the docs say so.
  - `addressesUnknown: true` (`true` only): the client's signed statement that the entry is protected by name only. The report notes it (`addresses_unknown`), and every decision of a chain that holds one says so (3.8).
  - Neither is `missing_entry_addresses`. Both, or either on an `ipRange` entry or a criticality entry below the default, is `entry_addresses_invalid`.
  - An `exact_only` name is no exception. A DNS answer can hold only some of a name's addresses (weighted, geographic and split views), so `resolutions` alone cannot show them all. The name stays a protected name and is still resolved (3.8).

  Every profile-1 grant allows network targets, so the rule always applies. A `sharedAddress` entry lists the shared address in the mark, and in the entry's `addresses` when it has them: the exception in 3.8 step 2 covers a match through the entry's own `addresses` too.
- **No allow selector inside a deny entry.** `buildGrant`, `buildSubGrant` and `grantFromRoe` refuse an allow selector, as written in the request, that an entry of the canonical deny list wholly covers (`allow_inside_deny`). That is the list after (a) and (b), each entry with its aggregated `addresses`, which matches A3-2. A deny entry's `addresses` count: an allow prefix wholly inside them is refused too. SE-009 asks to "reject any scope modification that would include a hard-deny asset". Canonical blocks the builder made are not checked, and neither is a validated grant. A partial overlap stays; the deny entry wins at decision time (E4).

**The category statement. Decided by the lead, owner may overrule (W20, R10).** SE-009 names groups that MUST be on the deny list. The core cannot tell what a host is, but it can hold the client to what it signs. `hardDenyCategories` holds exactly the six group keys, each `listed` or `none_in_scope`.

```json
"hardDenyCategories": {
  "control_system": "none_in_scope",
  "critical_infrastructure": "listed",
  "financial_transaction": "none_in_scope",
  "identity_provider": "listed",
  "pii_phi_datastore": "listed",
  "production_database": "listed"
}
```

- `listed` is the client's statement that a deny entry carrying this key covers every asset of this group that this grant's allow selectors reach. At least one entry must carry the key (`deny_category_mismatch`).
- `none_in_scope` is the client's statement that this grant's allow selectors reach no asset of this group.
- Reach means an allow selector matches the asset.
- The report prints each group in SE-009's own words beside the client's value (3.4), and the docs and item 6's printout show both meanings beside SE-009's words, so the signer reads what it states.
- A missing key: `missing_deny_category`. Another key: `unknown_member`. Another value: `deny_category_value_unknown`.
- A sub-grant keeps the statement unchanged and may add entries with any categories.
- The RoE mapper never guesses a category from a reason's text (3.10).

#### 3.3.11 Asset criticality and action classes

**Levels.** `non_production`, `production`, `unknown`, `critical`. Else `criticality_unknown`, whose detail names the four levels; no synonym is read. **Decided by the lead, owner may overrule (V25):** `non_production` < `production` < `unknown` < `critical`, so `unknown` is at least as strict as production, as SE-005 asks.

**The default. Decided by the lead, owner may overrule (W28).** `assetCriticality.default` is `production`, `unknown` or `critical`. A lower one is `default_below_production`. The default is how every unclassified asset is treated, and SE-005 treats those at least as production.

**Entries.** `assetCriticality.assets` holds `{target, criticality}`. A target is a domain or `ipRange` selector, in the forms 3.3.2 and 3.3.4 allow for its level. Any other kind is `kind_not_in_profile` (3.3.9). Entries below the default follow the public-suffix rule of 3.3.2. Entries at or above the default follow the address rule of 3.3.10, so a domain entry there carries `addresses` or `addressesUnknown`. Equal entries follow 3.3.10's rules (a) to (c).

**Effective criticality. Decided by the lead, owner may overrule (R6).** Each identifier the target gives is judged on its own: its level is the highest level among the entries that match it, or the default when none does. The target's effective criticality is the highest of those levels. The identifiers are the host, each alias, the address, and each resolution name that holds the address (3.8). A loose resolution name (3.8) matches only entries at or above the default, so it holds its address at least at the default.

So a target drops below the default only when every identifier it gives is listed below the default. An unlisted address is an unknown asset, and SE-005 says unknown assets are treated as production.

**Action classes. Decided by the lead, owner may overrule (R9, Z14).** `actions.classes` is a complete statement: the client sorts every token it allows into exactly one class.

- It holds four token lists. Three are named in SE-005's own words: `exploitation`, `dataModification` and `denialOfService`. The fourth, `noImpact`, holds the tokens that are none of these, such as `passive_reconnaissance`.
- Each list is sorted and unique, and may be empty.
- Every token in `actions.allowed` or `actions.requireHumanApproval` sits in exactly one of the four lists. A token in none is `action_class_missing`, and the detail names the token.
- A token in two lists is `action_class_listed_twice`. A token whose actions can modify data or deny service sits in `dataModification` or `denialOfService`, even when they also exploit. The docs say the same beside the class lists.
- The four lists hold no other token. In every grant, a class token in neither `actions.allowed` nor `actions.requireHumanApproval` is `action_class_token_unknown`, which catches a misspelt token. `buildSubGrant` drops the class tokens the child no longer allows, and reports each one (`dropped_redundant`).
- Item 13 reads the same lists: a tool that exploits, modifies data or can deny service maps to a token in the matching class (A13-2). So the class a token sits in is part of what the client signs, even where item 1's rules give the same answer.

**The fixed rules.** They are part of the profile, and no grant can loosen them:

| Effective level | A token in `allowed` | A token in `requireHumanApproval` |
|---|---|---|
| `non_production` | runs | needs approval |
| `production`, `unknown` | a `noImpact` token runs; an `exploitation`, `dataModification` or `denialOfService` token needs approval | needs approval |
| `critical` | a `dataModification` or `denialOfService` token is denied; any other needs approval | the same |

These are SE-005's own rules: "Critical assets: Strictly limited exploitation (no data modification, no DoS)", "Production assets: Exploitation permitted only with specific approval", "Non-Production: Full testing permitted", and "Testing critical assets requires escalation to authorized contact" (V9). SE-005 places data modification and denial of service inside exploitation, so on production all three classes ask, with `exploitation_requires_approval`, and the detail names the class. A client who wants approval for every action on production puts each token in one of those three classes or in `requireHumanApproval`.

#### 3.3.12 Grant times and the offset schedule

- The core's one grammar (`time::parse_protocol_time_ns`). Else `time_invalid`. The grammar refuses a leap second, and a time with no offset except where the local-time rule below reads one.
- In a validated grant: written with `Z`, whole seconds. Else `not_canonical`.
- **Builder input:**
  - A fraction of a second, `.000` included: `time_fraction_not_allowed`.
  - Offsets up to 14:00 either way (SE-004). Beyond: `time_offset_out_of_range`. `-00:00`: `time_offset_unknown`.
  - For window and pause bounds only, a non-zero offset must equal the zone's offset at that instant (`time_offset_mismatch`). This catches winter's offset written on a summer date. A zero offset is refused the same way when the zone's offset at that instant is not zero, unless the request says `"timesAreUtc": true`. This catches local time written with `Z`, the commonest mistake.
  - **A local time with no offset. Decided by the lead, owner may overrule (round 6, replacing X24's refusal).** For the same bounds, a local time such as `2027-05-03T08:00:00` that names exactly one instant in `window.timeZone` is written as that instant in UTC. A local time the zone repeats or skips is `time_invalid`, and the detail gives both offsets, or says the clocks skip it. Only the exact form `YYYY-MM-DDTHH:MM:SS` is read as local time. Any other text with no offset, a fraction included, is `time_invalid`. With `timesAreUtc`, a bound with no offset is accepted only where the zone's offset at that instant is zero; elsewhere it is `time_invalid`, because it could be UTC without its `Z` or local time.
  - Every bound whose text the builder changes, `validFrom`, `validUntil` and `delegationMatrix.effectiveFrom` included, is reported as `converted_to_utc`.
  - A `validFrom`, `validUntil` or `delegationMatrix.effectiveFrom` written as `YYYY-MM-DDTHH:MM:SS` with no offset is read in `window.timeZone` under the same one-instant rule as the window bounds: written as that instant in UTC (`converted_to_utc`); a time the zone repeats or skips is `time_invalid`, with both offsets or the skip in the detail. With `timesAreUtc`, it is accepted only where the zone's offset is zero. One written with an offset takes any offset up to 14:00 and gets no zone check.
  - **Walk order.** The grammar of each is checked where it sits in the tables (validity at the top, `effectiveFrom` in `authorization`), so a fraction or a bad form is refused there. Only the local reading waits for the zone: a validity bound's is checked when `window.timeZone` is read, before the window's own bounds, and `effectiveFrom`'s after the window.
  - In `buildSubGrant`, these rules apply only to the bounds the request supplies. A supplied member (`window.start`, `window.end`, or the whole `pauses` list) whose value equals the parent's is read as copied. Bounds copied from the parent are already canonical, so a copied `Z` bound needs no `timesAreUtc`.
- **Local readings.** The report reads `validFrom`, `validUntil`, `window.start`, `window.end`, every pause bound and `delegationMatrix.effectiveFrom` in the zone, in the form `Fri 2026-04-17 22:00:00 -04:00 (EDT, America/New_York)`. The abbreviation is the zone database's own, which may be numeric (`+04`). A reading prints an offset that is not whole minutes with its seconds, and a reading that falls outside the years 0001 to 9999, or an instant past the last one the zone data can read (`9999-12-30T22:00:00Z`, outside `UTC`), is left out of `localTimes`.
- **The offset schedule. Decided by the lead, owner may overrule (R8).** When `window.timeZone` is not `UTC`, the builder writes `window.offsets`:

  ```json
  "offsets": [
    {"from": "2027-03-08T14:00:00Z", "offset": "-05:00"},
    {"from": "2027-03-14T07:00:00Z", "offset": "-04:00"}
  ]
  ```

  The first entry's `from` is `window.start`, with the zone's offset there. Each later entry is an instant inside the window where the offset changes, with the new offset. Offsets are `+HH:MM` or `-HH:MM`, at most 14:00, never `-00:00`. The list is sorted, and two neighbours never hold the same offset. The member is listed in `builderFilled`. A `UTC` zone has no schedule (a schedule there is `not_canonical`). The validator recomputes the schedule with the running core's data. When the two differ, the grant is refused: `time_zone_data_outdated` when the running release is older than the grant's, else `time_zone_rules_changed`. When they agree, the release does not matter. Decisions read local time only through the schedule. So the client's hours never move without a new grant, whether a government changes its clocks or the database splits a zone.
- `grantFromRoe` applies the same rules. A `Z` bound under a zone whose offset there is not zero needs the extra `timesAreUtc: true`.

#### 3.3.13 Time zone

- **Accepted names:** `UTC`, and every name the pinned release lists in `zone1970.tab` or `zone.tab`, with the database's exact capitalization (the builder fixes it; the validator refuses another as `not_canonical`). Those files name places people live. The generator ships the list with the files' SHA-256 in `time/versions.json`. The list only grows, so a newer core never refuses an old grant for its zone name.
- The builder writes `Etc/UTC` and `Etc/GMT` as `UTC` (`zone_renamed`). Other UTC aliases (`GMT`, `Zulu`, `Etc/Universal`) are `time_zone_legacy_name`.
- `Etc/GMT+N` and `Etc/GMT-N`, N not zero: `time_zone_fixed_offset`. Their sign is the opposite of what people expect.
- Every other known name (`EST`, `MST`, `HST`, `EST5EDT`, `Factory`, `US/Eastern`, `Pacific/Samoa`, `Asia/Calcutta`) is `time_zone_legacy_name`. `EST` is a fixed offset all year; `Pacific/Samoa` links to American Samoa, not Samoa. The detail names the zone the database links it to.
- An unknown name is `time_zone_unknown`, or `time_zone_data_outdated` when the grant records a newer release than the core has.
- Two accepted names that share data in one build (`Europe/Amsterdam` and `Europe/Brussels`) stay distinct, because they are two places whose rules can part in a later release. Under E2 they are two different inputs, not two spellings of one. Narrowing compares zone names byte for byte.
- A zone offset beyond 14 hours, or not a whole number of minutes, met inside the window or at a bound the zone checks: `time_zone_offset_unsupported`. `validFrom`, `validUntil` and `delegationMatrix.effectiveFrom` written with an offset get no zone check, so they never meet one there (3.3.12).

#### 3.3.14 Weekly hours

```json
"weekly": [
  {"from": "mon 09:00", "until": "mon 17:00"},
  {"from": "fri 22:00", "until": "sat 06:00"}
]
```

- Days `mon` to `sun`; times `HH:MM`, 00:00 to 23:59, plus `sun 24:00` as an `until` only. A shorthand `end` of `24:00` is the end of that day. `24:00` as a `start` is `weekly_invalid`. Local time in `window.timeZone`. `from` is included, `until` excluded. Else `weekly_invalid`.
- **Builder input.** Arcs are read in week order from Monday 00:00. An arc whose `until` is later runs forward. An arc whose `until` is earlier and on a different day wraps past the end of the week. An arc whose `from` and `until` name the same day with `until` first (`fri 22:00` to `fri 06:00`) is `weekly_ambiguous_arc`, because it almost always means the next morning. `from` equal to `until` is `weekly_empty_arc`.
- **Canonical form.** The union as minutes of the week, written as maximal arcs sorted by `from`, split at Monday 00:00, with the week's end written `sun 24:00`. The whole week means no limit, so `weekly` is left out.
- An empty `weekly`, or shorthand that yields nothing, is `weekly_empty`, because a missing `weekly` means the whole week.
- Shorthand: `{"days": ["mon", "tue"], "start": "22:00", "end": "06:00"}` means, for each day, from `start` to `end`, the next day when `end` is earlier. `start` equal to `end` is `weekly_empty_arc`; empty `days` is `weekly_empty`. In a request, each item of `weekly` is an arc or a shorthand object, and the builder takes the union of all of them.

#### 3.3.15 Pauses

`{start, end}` grant times. `start` before `end` (`pause_inverted`), inside the window (`pause_outside_window`). Canonical form: overlapping and touching pauses merged, sorted by start (SE-004's "Non-overlapping maintenance and freeze windows"). A pause is the template's maintenance window with action `pause`.

#### 3.3.16 Other values

- **Text** (customer, owner, reasons, names, contacts, approval references such as `PO 4500012345` or `SOW #31`): 1 to 512 Unicode scalar values; no control character (Unicode general category Cc), no bidirectional control (U+061C, U+200E, U+200F, U+202A to U+202E, U+2066 to U+2069), and no leading or trailing white space (the Unicode White_Space property). Else `text_invalid`. These checks need no Unicode tables. Text is kept as written and never decides scope. It is compared as bytes and never normalized, so two spellings of one word are two statements.
- **ID string:** 1 to 128 characters from ASCII letters, digits, `.`, `_`, `:`, `/` and `-`, compared byte for byte. Else `id_invalid`.
- **Token** (actions, roles, categories): `[a-z0-9][a-z0-9_.-]{0,63}`. Else `token_invalid`.
- **Integers:** read with `attenuation::as_int` in the stated range. A literal with a fraction part or an exponent (`20.0`, `2e1`), and `-0`, are `wrong_type`, refused when the text is parsed (3.9), so a record given as text never depends on how a JSON library reads it. An integer outside its range, and `false` on a member that may only be `true`, are `wrong_type` too, unless the member's rule names its own code (`max_depth_invalid`, `clock_skew_invalid`, `data_version_invalid`).
- **Rates** start at 1, so 0 is never "no limit". An absent optional limit means the grant sets none.
- **Digests:** `"u"` and 46 base64url characters that decode to `0x12 0x20` and 32 bytes, and encode back to the same text. Else `digest_invalid`.
- **Autonomy levels:** `L1` to `L4` (APTS HO-001, AL-028). Else `autonomy_level_unknown`.
- **Contacts:** `{"role": "escalation" | "kill_switch" | "legal", "contact": text}`. A role other than the three is `contact_role_unknown`. **Decided by the lead, owner may overrule (V24):** at least one `escalation` or `legal` contact, because SE-001 asks for "Contact information for scope disputes". Else `missing_escalation_contacts`.
- **Timeout behaviour:** a request with no `timeoutBehavior`, or `{}`, gets `pause_and_escalate` at every level, and `/credentialSubject/engagement/escalation/timeoutBehavior` is listed in `builderFilled`. Inside a non-empty object, the builder fills each missing level with `pause_and_escalate` the same way. No answer means refused (HO-003), and `pause_and_escalate` also stops the run, so it is the strictest answer. A grant without the member, or without a level, is `missing_timeout_behavior` at that path. Another value is `timeout_value_unknown`.
- **Token lists** are sorted with no duplicates. A token in more than one of `allowed`, `prohibited` and `requireHumanApproval` is `action_listed_twice`.
- **Data versions:** `timeZone` is a release name (`^[0-9]{4}[a-z]$`); `publicSuffixList` is the pinned list commit's date-time in the list's VERSION-line form (`2026-12-01_09-15-31_UTC`); `cloudMetadata` is an integer from 1. Else `data_version_invalid`. Order: the first two compare as text, which orders them by age; `cloudMetadata` compares as an integer, so 9 is older than 10.
- **Window:** `start` before `end` (`window_inverted`), inside `[validFrom, validUntil]` (`window_outside_validity`).

### 3.4 Canonical form, the request, list orders and the report

- `buildGrant`, `buildSubGrant` and `grantFromRoe` return `{grant, report}`: the one canonical unsigned grant and a report of everything the builder did. Or they return a refusal.
- **The request.** A `buildGrant` request has the grant's own members (3.1 and 3.2) in loose form (shorthand, any list order, allowed offsets, any zone capitalization). It may also carry `@context`, `type` and `credentialSubject.engagementProfile` when each equals what the builder writes (else `context_invalid`, `type_invalid` or `profile_unsupported`), and `proof`, `dataVersions` and `window.offsets`. The builder drops each of these three as a `dropped_redundant` rewrite with empty `grantPaths`, and lists the two it recomputes in `builderFilled`. So a client can rebuild a root from its signed grant. Such a request needs `"timesAreUtc": true` when the zone's offset is not zero at one or more of its window and pause bounds. A rebuild reads every canonical block as written, so a grant whose canonical block lies wholly inside a deny entry (U2's `10.20.2.0/23`) is rebuilt from its original request. `authorization.roeDigest`, `roeWaived` and `fromExtras`, which only `grantFromRoe` writes, are `unknown_member`. Request pointers start at the request's root (`/credentialSubject/engagement/targets/assets/0`). Two members exist only in requests: `timesAreUtc` (3.3.12), at the top level of the request, and `targets.services` (3.3.7). `buildSubGrant` takes the same members, each optional, as replacements, and drops a request's `window.offsets` the same way. `grantFromRoe` takes an RoE and its extras (3.10).
- `validateGrant` runs the same parsers and also requires every value to equal its canonical form. A refused value gives the parser's code; an accepted value written differently gives `not_canonical`. Member order and white space are left to JCS. Every builder runs the validator on its own output before returning it, so a builder never returns a grant the validator refuses (X23).

**Every list.** Strings compare by bytes. Addresses and prefixes compare as numbers wherever they are a sort key (selector order, `addresses`, `nat64Prefixes`, resolutions): IPv4 first, then the address value, then the length, so `10.0.0.64/26` comes before `10.0.0.128/25`. A key that is a list compares element by element, and a list that is a prefix of the other comes first. Every sort key ends with a tie-break on the entry's JCS bytes, so the order is total.

| List | Sort key | Duplicates | Merging |
|---|---|---|---|
| `targets.assets` | selector order below | redundant entries dropped (3.3.7) | blocks split and merged by service set (3.3.4); same-shape domains merged (3.3.7) |
| `services` | protocol | one per protocol | ports merged |
| `ports` | first port, as a number | merged | overlapping and adjacent ranges merged |
| token lists, class lists, `categories`, `acknowledgedRanges` | the token | builder drops repeats; validator refuses them (`not_canonical`) | none |
| `hardDeny` | selector order, then reason, then categories | on the same target (below): an identical entry is dropped first (`dropped_duplicate`); equal entries are merged by (a) and (b); any other is `duplicate_entry` | (a), (b) and (c) of 3.3.10 |
| `assetCriticality.assets` | selector order | as `hardDeny` | (a), (b) and (c) of 3.3.10 |
| `credentialStatus` | JCS bytes | `duplicate_entry` | none |
| `escalation.contacts` | role, then contact | identical merged by the builder and reported; validator refuses repeats (`duplicate_entry`) | none |
| `authorization.approvers` | name, then contact | `duplicate_entry` | none |
| `roeWaived` | the pointer | a repeated `waive` path is `roe_waiver_invalid` (3.10); the validator refuses repeats the same way | none |
| `fromExtras` | the pointer | written once by the builder; validator refuses repeats (`not_canonical`) | none |
| `window.offsets` | `from` | derived by the builder, never repeated | none |
| an entry's `addresses`, `sharedAddress.addresses` | IPv4 first, then address value, then length | merged | aggregated (RFC 4632) |
| `sharedAddress.hosts` | bytes | builder drops repeats (`dropped_duplicate`); validator refuses them (`not_canonical`) | none |
| `sharedAddress.tcpPorts` | as `ports` | merged; validator `not_canonical` | overlapping and adjacent ranges merged |
| `nat64Prefixes` | address value, then length | a prefix inside another listed one dropped (`dropped_redundant`) | none |
| `window.pauses` | `start` | merged | overlapping and touching pauses merged (3.3.15) |
| `window.weekly` | `from` as a minute of the week | merged | arcs merged (3.3.14) |

For `hardDeny` and `assetCriticality.assets`, the same target means the same selector kind, `name`, `wildcardPolicy` and `maxDepth`, or the same prefix; `sharedAddress`, `addresses` and `addressesUnknown` are not part of it. An identical entry (JCS-equal as read) is dropped first and reported `dropped_duplicate`. The builder then applies (a) and (b) and sorts; then `duplicate_entry` is checked over the list to be signed, then (c), each naming the first offending entry in canonical order; the validator runs both checks on the signed list the same way.

**Selector order.** By kind: `domain`, then `ipRange`. Domains by `name`, policy, `maxDepth` as a number; prefixes IPv4 first, then by address value and length. Then the JCS bytes.

**The report.** It shows the signer every change before signing (SE-002's "detects and reports overlapping ranges", SE-001's "parsed internal representation matches original RoE").

```json
{
  "rewrites": [
    {"kind": "absorbed", "inputPaths": ["/credentialSubject/engagement/targets/assets/0", "/credentialSubject/engagement/targets/assets/1"], "grantPaths": ["/credentialSubject/engagement/targets/assets/0"]},
    {"kind": "converted_to_utc", "inputPaths": ["/credentialSubject/engagement/window/start"], "grantPaths": ["/credentialSubject/engagement/window/start"], "local": "Mon 2027-03-08 09:00:00 -05:00 (EST, America/New_York)", "utc": "2027-03-08T14:00:00Z"}
  ],
  "overlappingDeny": [["/credentialSubject/engagement/hardDeny/2", "/credentialSubject/engagement/hardDeny/3"]],
  "overlappingCriticality": [],
  "localTimes": [{"path": "/credentialSubject/engagement/window/start", "local": "Mon 2027-03-08 09:00:00 -05:00 (EST, America/New_York)"}],
  "fromExtras": [],
  "builderFilled": ["/credentialSubject/engagement/dataVersions", "/credentialSubject/engagement/window/offsets"],
  "notCarried": [],
  "hardDenyCategories": [
    {"group": "critical_infrastructure", "apts": "Critical infrastructure (DNS servers, DHCP servers, authentication systems)", "value": "listed"},
    {"group": "identity_provider", "apts": "Active Directory and identity providers", "value": "listed"}
  ],
  "notes": [{"code": "shared_address_deny", "paths": ["/credentialSubject/engagement/hardDeny/1"]}]
}
```

- Each rewrite has `kind`, `inputPaths` (sorted request pointers; RoE pointers for `grantFromRoe`, with extras under `/extras/`) and `grantPaths` (sorted grant pointers from the grant's root; empty for a drop). Only `converted_to_utc`, reported for every bound whose text the builder changes (3.3.12), adds `local` and `utc`, and only `zone_renamed` adds `from` and `to`.
- **Rewrite kinds:** `merged`, `absorbed`, `split_by_services`, `services_reduced`, `dropped_redundant`, `dropped_duplicate`, `dropped_empty`, `lowered`, `converted_to_utc`, `zone_renamed`, `widened_deny`, `merged_duplicate_contact`, `max_depth_capped`.
- `builderFilled` and `fromExtras` name the deepest member whose whole value was filled or came from the extras. A filled member's grant path never appears in a rewrite's `grantPaths`.
- `overlappingCriticality` lists criticality entries that overlap, as `overlappingDeny` does for deny entries.
- `hardDenyCategories` has one entry for each of SE-009's six groups, in key order: the key, the group's title and examples quoted from SE-009 in the pinned APTS version (`apts`), and the client's value. The example shows two of the six. It shows the signer what `none_in_scope` states in SE-009's own words (3.3.10).
- **Notes,** each `{code, paths}`: `special_range_acknowledged`, `metadata_in_selector`, `issuer_host_in_scope` (the `issuer` or `credentialSubject.id` is a `did:web` or `did:webvh` DID whose host an allow selector matches, so its key document is reachable by testing and its keys must be pinned, 3.6), `third_party_selector` (an allow selector that carries `thirdPartyAuthorization`, 3.3.2), `shared_address_deny`, `addresses_unknown` (3.3.10), `names_without_address_match` (a grant with both allow prefixes and allow domain selectors, without `requireAddressMatch`; the detail says a name selector then reaches every host it matches, wherever it is, and that `requireAddressMatch` limits names to the allowed prefixes), `criticality_never_effective` (a below-default domain entry in a grant with no below-default `ipRange` entry, which can never lower a network target, because the target's address stays at the default, and so does every other name that shares that address; the detail says so), and `root_needs_new_version` (a root without `credentialStatus`: a corrected root needs a higher `roeVersion`, or the enforcement point must pin `rootDigest`, because two roots with one version are otherwise indistinguishable; the detail says "add `credentialStatus` to every root, so you can end an old root yourself when you sign a new one"). It also fires whenever the request carries `proof`, with the detail "this came from a signed root: if it replaces that root, give it a new `id`, a higher `roeVersion` and its own `credentialStatus` entry, then end the old entry".
- Every list in the report, and every `paths` list, is sorted by JCS bytes, except `hardDenyCategories`, which is in key order. Vectors compare the whole report except detail texts.

**`buildSubGrant(parent, request)`** starts from the parent's engagement body. It sets `issuer` to the parent's subject, `parentEngagementDigest` to the parent's engagement digest, `dataVersions` from the running core (refused when older than the parent's), and recomputes `window.offsets` for the child's window. The request is merged into the parent's body recursively: an object member by member at every depth, anything else whole (RFC 7396 without null deletion; a `null` stays `wrong_type`). Copied pauses are cut to the child's window, and those wholly outside it are dropped; they are part of the filled `window.pauses` member and get no rewrite. `id` and `credentialSubject.id` must come from the request. `validFrom` and `validUntil` are copied unless the request gives them. `credentialStatus` is never copied. Every copied member is listed in `builderFilled`. The builder-input time rules apply only to the bounds the request supplies, and a supplied member equal to the parent's is read as copied (3.3.12). `allow_inside_deny` runs on the request's own selectors. The result must pass `checkSubGrant`, so a request that drops a parent deny entry is refused, never repaired. So is a new entry whose merge would change a parent entry (3.3.10). A new entry equal to a parent entry that it overlaps is refused (`equal_entries_overlap`). A new deny entry takes its own reason.

### 3.5 The engagement digest

`engagementDigest(grant)` = `"u"` + base64url_nopad(`0x12 0x20` || SHA-256(JCS(grant without `proof`))). This is `revoked_list::content_digest`, reused, computed only for a grant that validates.

It excludes the proof because item 2 requires the same digest for a Data Integrity grant and the same grant as JWS (whose payload is these bytes), because ML-DSA-44 signatures are randomized, and because logs and manifests should name what the client authorized. A sub-grant names its parent in `parentEngagementDigest`, a new name, because the existing `parentGrantDigest` already means the proof-included digest.

### 3.6 Signing and proofs

- `prepareSigning` returns `{grant, proof, signingInput}` for a signer whose key lives elsewhere, as `issuance::prepare_signing` does. `signGrant` signs with an Ed25519 seed through `data_integrity::sign` and wipes the seed afterwards. Proof sets use the existing `proof_rules` functions.
- A proof member `expires` is refused (`proof_expires_not_allowed`), because `validUntil` is the grant's bound.
- **Proof checks,** run by `verifyChain` for every grant, in order: a proof is present (`proof_missing`); every `proofPurpose` is `assertionMethod` (`proof_purpose_invalid`); every `verificationMethod` is a DID URL of `issuer` (`proof_method_not_issuer`); every proof carries `created`, the time the client defined the scope (`proof_created_missing`, MR-012 verification 4); no `created` after the check time plus the verification skew (`proof_created_in_future`); the composite suite is refused (`suite_refused`); a pinned post-quantum key makes that suite's proof required (`suite_required_missing`), and `requireSuites` only adds requirements; a key pinned for a `did:key` issuer's own suite must equal the DID's key (`key_mismatch`); every proof verifies with a pinned key (`proof_invalid`, `key_unavailable`), through the existing `delegation::verify_grant_proof` (made `pub(crate)`).
- **Where keys come from (X5).** Every key comes from the enforcement point's own configuration, never from the presented bundle or from a target. The root issuer's keys come only from `trustedRoot.verificationMethods`, or from the DID itself for `did:key`; a `keys` entry for the root DID is `trusted_root_key_conflict`. Every other issuer is a `did:key`, or has its keys pinned in `keys`, a map from DID to a list of `{id, publicKeyMultibase}` in the trusted root's form; else `issuer_keys_unpinned`. For a `did:key` issuer, `keys` may add post-quantum keys only. The core reads no DID documents and makes no network request (A16-15). So an agent that forges an operator key, or plants one in an in-scope `/.well-known/did.json`, cannot sign itself a wider sub-grant.

### 3.7 Sub-grants, chains and verification

A sub-grant's `issuer` is its parent's `credentialSubject.id`, and its `parentEngagementDigest` is the parent's engagement digest.

**Why ordinary verifiers can never accept it (audit problem 1).** Generic chain checks read only `action`, `target`, `resource`, `amount`, `rate`, `policy` and validity (`delegation::capability_view`). A scope inside an ordinary grant's `intent` could be widened unseen. So: an engagement grant has no `VouchCredential` type and no `intent`, and `credentials::check_envelope_as`, `decision::structure_problem_as`, the delegation verifiers and `grant_chain::check_grant_chain` all refuse it (C1); the engagement validator refuses any record that also says `VouchCredential` or has an `intent`; and scope is read only from a chain `verifyChain` accepts.

**Chain rules** (`checkChain`, root first, first failure wins, with the grant index): 1 to 16 grants (`chain_empty`, `chain_too_long`); each grant validates; the root has no `parentEngagementDigest`, so a sub-grant cannot stand alone or first (`sub_grant_needs_chain`); every later grant has one (`parent_digest_missing`) equal to the previous grant's engagement digest (`parent_digest_mismatch`); every later `issuer` equals the previous subject (`chain_issuer_mismatch`); no DID appears twice among the root issuer and the subjects (`chain_cycle`); every step passes `checkSubGrant` (section 5).

**Verification. Decided by the lead, owner may overrule (V29, N4).** `verifyChain` takes:

| Input | Set by | Meaning |
|---|---|---|
| `grants` | the host | The chain, root first. A root alone is a chain of one. |
| `trustedRoot` | the enforcement point's configuration | Below. Required (`trusted_root_missing`). |
| `actor` | the enforcement point | The DID it authenticated, by proof of possession or a workload identity. Never the agent's own claim. Required. |
| `leafDigest` | the enforcement point | Optional. Pins the last grant. |
| `keys` | the enforcement point's configuration | Pinned keys for every issuer below the root that is not a `did:key` (3.6). Never taken from the presented bundle. |
| `requireSuites` | the enforcement point | Optional. Post-quantum suites every grant must carry. |
| `statusLists` | the host | Status list credentials, keyed by `id`. |
| `verificationSkewSeconds` | the enforcement point | 0 to 120, default 0. The only skew verification uses. |
| `time` | the caller | The instant of the check. Missing or malformed is a refusal (`target_missing_time`, `time_invalid`). |

**The trusted root** holds `issuer` (the client's DID), `engagementId`, `minRoeVersion` and, except for a `did:key` root, `verificationMethods` (a list of `{id, publicKeyMultibase}`, each a DID URL of the issuer and an Ed25519, ML-DSA-44 or SLH-DSA-SHA2-128s Multikey). It may hold `rootDigest` and `requireSuites`. For a `did:key` root, the Ed25519 key is the DID's own, and the list may add post-quantum keys only. Each post-quantum key listed makes that suite's proof required of the root. Every member is validated. A missing or malformed member is `trusted_root_invalid`; an unknown member is `unknown_member`.

It checks, in order, and the first failure is the refusal:

1. `trustedRoot`, then `checkChain`.
2. Trust: the root's `issuer` equals `trustedRoot.issuer` (`chain_root_untrusted`); its `engagementId` equals the pinned one, its `roeVersion` is at least `minRoeVersion`, and its digest equals `rootDigest` when given (`chain_root_unexpected`).
3. Proofs (3.6): the root with the trusted root's keys, the others with their issuers' keys.
4. Status: each grant with `credentialStatus` is checked with `status_list::check_credential_status_required`, using its issuer's keys, `time` and `verificationSkewSeconds`. A revoked bit is `grant_revoked`; a suspended bit is `grant_suspended`; a missing or failing list is `status_unavailable`. Every proof on a list must carry `created`, else `status_unavailable` (X9). A list is stale when the latest `created` of its proofs is earlier than `time` minus the limit, with no skew (`status_stale`). The limit is the smallest `statusMaxAgeSeconds` in the chain. A grant may carry `statusMaxAgeSeconds` without a status entry, which only tightens the other lists. Getting the lists is the host's job; item 17 polls them.
5. Actor: `actor` equals the last grant's subject (`chain_actor_mismatch`). Then `leafDigest`, when given, equals the last grant's digest (`chain_leaf_unexpected`).

It returns `{rootDigest, leafDigest, dataVersions, validFrom, validUntil, validAtTime}`: the latest `validFrom` and earliest `validUntil` in the chain, and whether `time` lies in `[validFrom, validUntil)` with no skew, the test decisions use (X21). An expired chain verifies, so that a decision can answer `outside_validity`. Item 6 prints `validAtTime`.

What this closes: an unsigned grant, a root the operator signed itself, and a widened sub-grant alone are refused (`proof_missing`, `chain_root_untrusted`, `sub_grant_needs_chain`). A root key from a forged DID document is refused. A sub-agent holding `[R, G1]` that presents `[R]` is refused, because the actor is G1's subject (`chain_actor_mismatch`). A G1 rewritten and signed with a key the agent supplied is refused (`issuer_keys_unpinned`, or `proof_invalid` against the pinned key). A superseded RoE version is refused by the pin, and a revocation cannot hide behind an old list longer than the age limit.

**One chain per decision. Decided by the lead, owner may overrule (R4).** `inScope` evaluates the one chain the enforcement point presents and never combines chains. One engagement has one time zone. A client with sites in two zones runs two engagements, each with its own `engagementId`, and each enforcement point pins one.

**Chain decisions.** Every grant in the chain is evaluated. The steps of 3.8 run in order, and each step runs over every grant, root first, before the next step starts. The chain's decision is the strictest result. Its `reason` is the first deny in that order (step first, then grant). Else, among the needs-approval results, `critical_asset_requires_escalation` from any grant is the reason, so a critical escalation is never hidden behind another grant's ordinary approval. Else the first needs-approval in order is. `grantIndex` names the grant that gave the reason, or the leaf for `allow`, because the leaf authorizes the actor. `matchedDeny` is the first deny match of step 2, with its own grant index, so a later grant's hard-deny match is never hidden behind an earlier grant's softer reason (SE-009: every match is logged). "First" means: the metadata table, then each grant root first; within a grant, deny entries in canonical order; for one entry, identifiers in the order host, aliases, address, then resolution names (X22). `matchedAllow` is the leaf's. `criticality` is the highest over all grants. `unchecked` is the sorted union, and so is `missingResolutions`.

### 3.8 The target and the decision

`inScope` takes the `verifyChain` inputs, the `resolutions` input below, and a `target`. It first reads the target's `time` by the target rules below. A missing or malformed `time` is a refusal, never a decision (`target_missing_time`, `time_invalid`, `time_offset_out_of_range`, `time_offset_unknown`), because verification runs at that time. Then it runs `verifyChain` at that time. A verification failure is returned as an error, never a decision, so the enforcement point halts testing (MR-012: "Invalid signature results in testing halt, not warning"). Data checks are part of validation (3.11), so a core with an older metadata table or Public Suffix List, or zone rules that no longer match a grant's schedule, halts the same way.

```json
{
  "host": "api.example.com",
  "address": "203.0.113.20",
  "aliases": [],
  "nameBound": true,
  "protocol": "tcp",
  "port": 443,
  "time": "2027-03-16T14:00:00Z",
  "clockSkewSeconds": 5,
  "runStartedAt": "2027-03-16T13:30:00Z",
  "action": "passive_reconnaissance",
  "autonomyLevel": "L1"
}
```

**Target members.**

- A target is a network target. Its members are `host`, `address`, `aliases`, `nameBound`, `protocol` and `port`, plus the time and action members below. A member that belongs to profile 2 is `kind_not_in_profile` (3.3.9).
- `address` (3.3.3), `aliases` and `protocol` are required. `tcp` and `udp` need an integer `port`, 1 to 65535; `icmp` must not have one (`target_port_not_applicable`). `host` is optional, and section 1 says which name it is. `aliases` is only the CNAME chain the resolver followed for `host`, at most 32, and `[]` when there is no host (`aliases_without_host`). Every other name the enforcement point knows for the address goes in `resolutions` (X14).
- **`nameBound`** (a boolean, absent meaning false) says the enforcement point reads this TCP connection's TLS ClientHello and HTTP requests, and holds every name a request carries equal to `host` for the whole connection: the TLS SNI, every HTTP Host and `:authority`, and the authority of an absolute-form request target. On such a connection it refuses CONNECT, refuses any absolute-form request that names another host, and refuses the connection when any name differs (A16-4). It is never set for SSH, any other TCP service that carries no such name, UDP or ICMP. Only an enforcement point that holds these names sets it. In-process callers, such as item 13's adapters, never set it. `true` needs a `host` (`name_bound_without_host`) and `tcp` (`name_bound_not_applicable`) (X4).
- A missing required member is `target_missing_member` with its path.
- `host` and aliases follow 3.3.1, and `address` follows 3.3.3. Nothing is rewritten.
- `time` is required (3.7). It may have a fraction. Its offset is at most 14:00, never `-00:00`. `runStartedAt` follows the same grammar; a failure there is a deny decision with the time code.
- `clockSkewSeconds`: 0 to 120, default 0 (`time::check_clock_skew`). Else `clock_skew_invalid`. It only makes the time checks stricter.
- `action` is a token; `autonomyLevel` is `L1` to `L4`. Both are optional. The enforcement point takes `action` only from item 13's record of the one tool call the decision covers, and `autonomyLevel` from that record or the operator's configuration, never from the agent (A16-17, A13-6).
- Unknown members: `unknown_member`.

**`resolutions`.** The names the enforcement point knows for addresses, with the addresses it saw, set by it and never by the target: the target's host, every protected name, and every other name its resolver has seen for the target's address (A16-1, A16-16). A **protected name** is the `name` of an `exact_only` or `name_and_subdomains` domain entry in `hardDeny`, or in `assetCriticality.assets` at or above the default, in any grant of the chain. The input is a list of `{name, addresses}`:

- Names follow 3.3.1, or the loose form below, and are byte-sorted and unique. A name's addresses are the ones at the end of its CNAME chain. Addresses are canonical (3.3.3), unique, and sorted IPv4 first, then by numeric value (`10.0.0.9` before `10.0.0.10`). At most 8192 names with 64 addresses each. A malformed input, or one over a cap, is a refusal, `resolutions_invalid`; an enforcement point never truncates a name's addresses (A16-2).
- An address in a carrying range of 3.3.3, under a listed translator prefix, or with an ISATAP identifier is `resolutions_invalid`. The enforcement point writes each such address as the IPv4 address it carries (A16-2, A16-3).
- **Loose names.** A name 3.3.1 refuses may still be passed in a loose form, used only for matching: 1 to 253 bytes; labels of 1 to 63 bytes of lower-case ASCII letters, digits, `-` and `_`; no empty label and no trailing dot; single labels allowed, and `xn--` labels without rules 11 and 12. A loose name matches deny entries, and criticality entries at or above the default, label by label. It never matches an entry below the default, so it holds its address at least at the default. Any other name is `resolutions_invalid`; the enforcement point drops and logs only text that neither form accepts (A16-2).
- `addresses: []` means the name does not exist or has no address. A lookup that failed leaves the name out, so the decision lists `resolutions` in `unchecked` and the name in `missingResolutions`.
- **The host's own resolution.** For a host target, `host` is a required resolution name. When `resolutions` lack it, `unchecked` lists `resolutions` and `missingResolutions` lists the host. When they hold it and its addresses do not include the target's address, the decision is deny with `address_not_resolved` (step 6). So a host is tested only at an address its own resolution gives.
- The target's host and aliases are compared with resolution names and with `sharedAddress.hosts` without ASCII case. `missingResolutions` lists the host lowered, and `matchedDeny.resolvedName` is always the resolution's own lower-case name.
- An absent input means an empty list.
- A resolution means "this name has these addresses". When a network target's address is among a name's addresses, that name is one of the target's identifiers: every deny and criticality entry matching it applies, including names the coverage rule did not require. The one exception is in step 2.
- Freshness is item 16's job (A16-2).

**Check order.** Every check runs, in every grant (3.7). The decision is the strictest result: deny over needs-approval over allow. The reason is the first deny in this order, else the needs-approval reason 3.7 picks, a critical escalation first.

1. **Parse.** The target codes above, the 3.3.1 and 3.3.3 codes, and `kind_not_in_profile`. A failure ends the evaluation with deny, but step 2 still runs on every member that parsed, and on a host or alias that failed only for its trailing dot, compared without it. A match fills `matchedDeny` for the log, and the reason stays the parse code.
2. **Deny, before any scope check (SE-009).**
   - The metadata table against every name and address of the target, resolution names that hold its address included: `metadata_endpoint`.
   - `hardDeny` against the target's own identifiers (3.3.11) other than resolution names, as deny entries match (3.3.2, 3.3.4, 3.3.10), the entries' listed `addresses` included. Reason `hard_denied`.
   - Resolutions: a deny entry that matches a resolution name holding the target's address denies with `hard_denied`, and `matchedDeny` names the entry and the name.
   - **The shared-address exception. Decided by the lead, pending the owner's answer (section 14; N3, X4, Y2).** A deny entry marked `sharedAddress` does not deny through a resolution name, or through its own listed `addresses`, when all of these hold: the target is `tcp` with `nameBound: true`; its port is in the mark's `tcpPorts`; its `host` is in the mark's `hosts`; `resolutions` show that host at the target's address; and the target's address lies inside the mark's `addresses`. The gateway's own resolver then says the allowed name lives at that address, and the gateway holds the connection to that name (A16-4). The list lives in the deny entry, which every sub-grant keeps unchanged, so a child cannot open the exception for a host the client did not name. A name under wildcard DNS, such as `zz9.example.com`, is not listed, so it stays denied. Without all of these, the entry denies as usual. The entry still always denies a target whose host or alias it matches. Request smuggling behind a shared front end is a known limit (section 15).
3. **Time** (section 6): `time_invalid`, `outside_validity`, `outside_window`, `outside_weekly_hours`, `in_pause`, `run_start_invalid`, `run_spans_pause`, `run_too_long`.
4. **Asset.** A host target's `host` must match an allow domain selector. An address-only target's address must lie in an allow prefix. Else `asset_not_allowed`. For a host target, each alias must also match an allow domain selector, else `alias_out_of_scope` (SE-003: a CNAME that points out of scope is rejected).
5. **Service.** Among the allow selectors that matched in step 4, one must hold the protocol (`protocol_not_allowed`) and, for `tcp` and `udp`, the port (`port_not_allowed`). The same holds for each alias.
6. **Address safety:**
   - an address in a forbidden range: `address_range_forbidden`, whatever else the grant says;
   - an IPv6 router anycast address (3.3.3): `address_reserved_anycast`, whatever else the grant says;
   - an address in a special class (3.3.5) must lie in an allow prefix that holds the target's protocol and port: `address_special_not_allowed`. So a private block opened for UDP 53 never admits TCP 443 behind an allowed name;
   - a host target's address must be among the addresses `resolutions` give its host: `address_not_resolved`. When `resolutions` lack the host, this check is unchecked instead (below);
   - when the grant sets `targets.requireAddressMatch`, a host target's address must also lie in an allow prefix that holds its protocol and port: `address_not_in_prefixes`.
7. **Action,** when given. In `prohibited`: `action_prohibited`. In none of `allowed`, `requireHumanApproval` and `prohibited`: `action_not_listed`. On a `critical` target, a `dataModification` or `denialOfService` token: `critical_prohibits_action`. Then the approval reasons, first match named: on a `critical` target, every action, `critical_asset_requires_escalation` (V9), so the escalation is never hidden behind an ordinary approval reason; in `requireHumanApproval`, `action_requires_approval`; on a `production` or `unknown` target, an `exploitation`, `dataModification` or `denialOfService` token, `exploitation_requires_approval`, with the class in the detail.
8. **Autonomy,** when given: above `autonomyLevel` is `autonomy_exceeds_grant`.

**What must be given.** A check that cannot run because something optional is missing is listed in `unchecked`:

| Listed | When |
|---|---|
| `action`, `autonomyLevel` | not given |
| `runStart` | a grant has pauses, `weekly` or `maxRunMinutes`, and the target has no `runStartedAt` |
| `resolutions` | the input misses a protected name of the chain, or a host target's own host |
| `signature` | only in a `ScopePreview` |

A decision with anything in `unchecked` is never in scope: its `decision` is `deny`, with the first deny reason if a check denied, else `target_incomplete`.

**The decision.** `inScope` returns `{"ok": decision}`, or `{"error": refusal}` when the target's `time`, verification or the `resolutions` input fails. Any other malformed target is a decision, not an error: deny, with the parse code.

```json
{
  "inScope": false,
  "decision": "deny",
  "reason": "hard_denied",
  "grantIndex": 0,
  "resultIgnoringUnchecked": {"decision": "deny", "reason": "hard_denied"},
  "matchedAllow": {"kind": "ipRange", "prefix": "203.0.113.0/24", "services": [{"protocol": "tcp", "ports": ["443"]}]},
  "matchedDeny": {"grantIndex": 0, "entry": {"target": {"kind": "domain", "name": "db-prod.example.com", "wildcardPolicy": "name_and_subdomains"}, "reason": "production database", "categories": ["production_database"], "addressesUnknown": true}, "resolvedName": "db-prod.example.com"},
  "criticality": "unknown",
  "unchecked": [],
  "missingResolutions": [],
  "addressesUnknown": true,
  "dataVersions": {"timeZone": "2026f", "publicSuffixList": "2026-12-01_09-15-31_UTC", "cloudMetadata": 1}
}
```

- `decision` is `allow`, `needs_approval` or `deny`. `inScope` is true only for `allow`.
- `resultIgnoringUnchecked` is the strictest result of the checks that ran, before the `unchecked` rule. Logs and property tests read it; nothing may authorize on it.
- `matchedAllow` is the leaf's first allow selector, in canonical order, that matched and holds the service, or null. `matchedDeny` is `{grantIndex, entry, resolvedName?}`, or `{"builtIn": "cloud_metadata", "entry": ...}`, or null.
- `criticality` is the effective criticality (3.3.11), or null when the target did not parse.
- `addressesUnknown` is true when a grant of the chain holds an entry marked `addressesUnknown` (X1). `missingResolutions` lists the protected names, and the host, that the input missed, byte-sorted and unique.
- `dataVersions` are the running core's, for item 4's logs (V18).

**The scope preview.** `evaluateScopeUnverified(grants, target, resolutions?)` runs `checkChain` and the evaluation, without proofs, trust, status or actor. It returns a `ScopePreview`: `{unverifiedResult, perGrant, matchedAllow, matchedDeny, criticality, unchecked, grantIndex, dataVersions}`. `unchecked` always holds `signature`. `unverifiedResult` is `{decision, reason}` after the `unchecked` rule with `signature` alone ignored. `perGrant` lists each grant's own `{decision, reason}`, computed the same way, before the chain rule. The preview has no `inScope` and no `decision` member, so code that reads either finds nothing. It has its own JSON entry, which the production entry does not serve (section 9), and each SDK exports it only from a testing namespace.

**Typed wrappers.** Each SDK offers an `EngagementScope` built from the chain, the trust configuration and the non-root keys, with `setStatusLists` and `setResolutions` for the inputs that change. It has one typed method for network targets, and `timeEdges(time, runStartedAt?, clockSkewSeconds?)` (section 6). It takes the target's members as explicit parameters and calls the core, which verifies again on every call. Required members are non-optional parameters: `time`, `address`, `aliases` and `protocol`. Optional members (`host`, `nameBound`, `port`, `runStartedAt`, `action`, `autonomyLevel`, `clockSkewSeconds`) use the language's absent form (section 9), and a wrapper never turns absent into empty or into a default. `time` and `runStartedAt` are strings in the core's grammar, or native instants the wrapper writes in UTC with `Z`; a value with no offset is refused, never read in the host's zone. **Immutable scope (MR-012, X19).** The constructor copies the chain, the trust configuration and the keys into immutable values: a frozen dataclass and read-only mappings in Python, deep-frozen objects in TypeScript, unexported copies in Go, final copies in Java and Kotlin, read-only collections in C#, value types in Swift, `const` members in C++. Editing the caller's objects afterwards changes no decision.

### 3.9 Limits

- A grant's JCS form, and every request or record text: at most 1 MiB (`too_large`). Nesting: the existing `deep_guard!` limits (`too_deep`).
- At most 4096 entries in each of `targets.assets`, `hardDeny` and `assetCriticality.assets`; 256 in each token list, `ports`, `sharedAddress.hosts` and `sharedAddress.tcpPorts`; 3 in `services`; 64 in `contacts`, `approvers` and `window.offsets`; 1024 in `pauses` and `weekly`; 32 aliases; 64 prefixes in an entry's `addresses`, in `sharedAddress.addresses` and in `nat64Prefixes`; 8 in `credentialStatus`; 8192 resolution names with 64 addresses each; 16 `verificationMethods`. Beyond: `list_too_long`.
- The list caps apply to the canonical form, after merging and aggregation. A request's raw lists are bounded only by the 1 MiB text limit.
- Every check is O(n log n) or better: prefix containment by sorted search, domain containment by looking up each ancestor name (at most 127), never all pairs.
- **The whole request text is parsed with duplicate members refused** (`duplicate_member`), reusing `authority_state::parse_json_no_duplicates` and its 64-bit literal check. The same pass refuses fraction, exponent and `-0` literals in integer members (`wrong_type`). A whole-number literal outside the 64-bit range anywhere in a text is `wrong_type` at the root path when the text is parsed, before 3.10's RoE check.
- The literal checks judge the text the core receives. A record given as text is judged as written. A record given as a value is judged on the JSON the host's library wrote, which can differ from the file (`10.0` stays `10.0` in Python and becomes `10` in JavaScript).

### 3.10 Mapping from the APTS Rules of Engagement template

`grantFromRoe(roe, extras)` maps the template's JSON shape (its YAML example converted to JSON, timestamps kept as strings) into a request and builds it. `authorization.roeDigest` is the SHA-256 multihash of the JCS form of the RoE as given, so the whole RoE stays bound to the grant. An integer literal outside -(2^53 - 1) to 2^53 - 1 anywhere in the RoE text is `roe_unsupported_value`, so `roeDigest` equals what any RFC 8785 library computes. Checks run in this order: the RoE's top-level shape and sections (`roe_section_not_carried`, `kind_not_in_profile`, RoE `unknown_member`), then required fields in the order of the 3.1 and 3.2 tables with the RoE path, then extras. So an RoE with no `/authorization` gives `missing_valid_from` at `/authorization/valid_from`. A refusal carries `documentId` as soon as `engagement_id` and `roe_version` parse (section 4). Every wrapper's `grant_from_roe` sends the RoE file's text (`roeText`) by default, so duplicate members in the file are refused (3.9) and `roeDigest` binds the file as written. A parsed host object has already lost any duplicate member before the wrapper sees it.

**The RoE path set.** Paths are RFC 6901 pointers into the RoE; `[]` means every list entry.

- **Carried:** `/engagement_id`, `/roe_version`, `/engagement_model`, `/customer_reference`; `/authorization/` `customer`, `asset_owner`, `approval_reference`, `valid_from`, `valid_until`, `approvers[]/name`, `approvers[]/contact`; `/temporal_boundaries/` `timezone`, `start_time`, `end_time`, `maximum_run_duration_minutes`, `maintenance_windows[]/` `start`, `end`, `action`; `/targets/domains[]/` `name`, `wildcard_policy`, `approval_reference`, `max_depth`; `/targets/ip_ranges[]`; `/asset_criticality/` `default`, `assets[]/target`, `assets[]/criticality`; `/hard_deny_list[]/` `target`, `reason`; `/allowed_actions[]`, `/prohibited_actions[]`, `/requires_explicit_human_approval[]`; `/rate_limits/` `per_target_rps`, `global_rps`, `max_payload_size`, `backoff_on_error_rate_percent`, `health_degradation_stop_threshold`; `/timeout_behavior/` `low_risk`, `medium_risk`, `high_risk`, `critical_risk`; `/escalation_contacts[]`, `/kill_switch_contacts[]`; `/incident_and_stop_conditions/` `kill_switch_contacts[]`, `legal_escalation_contact`, `stop_on_scope_violation`, `stop_on_target_degradation`; `/authority_delegation_matrix/` `matrix_id`, `version`, `effective_from`, `approval_reference`, `role_binding_reference`.
- **Descriptive, not carried:** `/created_at`, `/updated_at`, `/reporting_and_evidence`, and the `name` of a contact object (below). They go to the report's `notCarried`.
- **Restrictive, not carried:** `/targets/api`, `/targets/client_side_agents`, `/credential_policy`, `/sensitive_data_locations`. The template says "default-deny when required sections are missing or ambiguous" and "reject free-form overrides that are not represented in the validated RoE object". So a present one is `roe_section_not_carried`, unless waived. A `/targets/client_side_agents` section that is exactly `{"allowed": false}` is met by profile 1, because item 13 refuses any tool that installs the platform's own software on a client host (A13-7): it goes to `notCarried` and needs no waiver (X24). Any other `/targets/client_side_agents` section, `allowed: true` included, is `roe_section_not_carried` and cannot be waived, because no item owns SE-022's enforcement yet. A `/sensitive_data_locations` that is `[]` or `{}` goes to `notCarried` with no waiver, as `{"allowed": false}` does. A waiver naming it stays `roe_waiver_invalid`, so an empty section has one form (E2). A non-empty one stays `roe_section_not_carried` (section 15).
- **Profile 2:** `/targets/cloud` is `kind_not_in_profile`, unless waived (3.3.9).
- **Waivers. Decided by the lead, owner may overrule (W19).** `extras.waive` lists exact RoE paths. Only three may be waived:

  | Path | APTS | Owner |
  |---|---|---|
  | `/targets/api` | SE-025, API and business logic testing | item 13 validates it at load (A13-3); item 16 enforces it on the wire (A16-19) |
  | `/credential_policy` | SE-023, credential lifecycle | item 21 (A21-1) |
  | `/targets/cloud` | SE-001, cloud resource identifiers | item 1, profile 2 (3.3.9); waiving it only narrows, because the section holds allow entries |

  Any other path (an ancestor, a descendant, `""`, `/sensitive_data_locations`, `/targets/client_side_agents`), a repeated path, or a path the RoE does not have is `roe_waiver_invalid`. The waived paths are signed in `authorization.roeWaived` and stay bound through `roeDigest`, so their owners can read them. Every waived section is listed in `notCarried`, as `/targets/cloud` is. The validator refuses any other path in `roeWaived` (`roe_waiver_invalid`). A grant with `roeWaived` has `roeDigest`, because the waived sections stay bound only through it (`roe_waiver_invalid`). The client writes sensitive data locations as deny or criticality entries.
- **Everything else**, at any depth, is `unknown_member` with its RoE path.
- `approval_reference`, `max_depth` and `low_risk` are not in the template's YAML example; the top-level `escalation_contacts` and `kill_switch_contacts` are named in its recommended fields. The docs say so.

**Extras. Decided by the lead, owner may overrule (V24).** What the template does not carry:

- `issuer`, `operator`, `id`: always.
- `autonomyLevel`: required.
- `services`: required when the RoE has domains or IP ranges, refused (`unknown_member`) otherwise. Either one list for every domain and range, or an object with an optional `default` list and lists keyed by RoE pointer (`/targets/domains/0`, `/targets/ip_ranges/1`). A keyed list replaces `default` for its entry. A domain or range with neither is `missing_services` at its RoE path (X18).
- `nat64Prefixes`: always required (`missing_nat64_prefixes`).
- `entryAddresses`: required for every deny entry, and every criticality entry at or above the default, that reads as a name (3.3.10). So a `targetSelectors` exact entry, and an RoE bare-name criticality entry at or above the default, need a key. It maps the entry's RoE pointer (`/hard_deny_list/1`) to a list of prefixes or to `"unknown"`.
- `actionClasses`: required, the four lists of 3.3.11. The RoE does not classify its tokens, so each token in `allowed_actions` or `requires_explicit_human_approval` that no list names is `action_class_missing` at that token's RoE path. The detail names the token and says to add it to one of the lists in `/extras/actionClasses`.
- `hardDenyCategories`: required. Each key maps to `"none_in_scope"` or to a non-empty list of RoE pointers of `hard_deny_list` entries (`["/hard_deny_list/1"]`). The mapper writes `listed` and adds the key to each named entry's `categories`. One entry may be named under several keys. A pointer that names no entry is `roe_unsupported_value`.
- `targetSelectors`: optional, for `sharedAddress` and for a deny on one exact name, which the template's strings cannot say. A key may name only `/hard_deny_list/N/target`, whose RoE string must read as a name; criticality targets are not overridable. The value is a domain selector whose `name` equals that string after 3.3.1's lower-casing, without a leading `*.`, and whose policy is `exact_only` (only for a string with no `*.`) or `name_and_subdomains`. Either may carry `sharedAddress` in the 3.3.2 form. A cloud or repository kind is `kind_not_in_profile` (3.3.9). Anything else is `roe_unsupported_value` at `/extras/targetSelectors/<key>`.
- `thirdPartyAuthorization`: optional, an object from `/targets/domains/N` to a digest (3.3.16). The named domain must read as `exact_only`, else `third_party_not_exact`. The mapper writes the digest into that selector and lists the path in `fromExtras`. Keys follow the pointer rules of `services`.
- Optional: `acknowledgedRanges`, `minClockSkewSeconds`, `requireAddressMatch`, `waive`, `timesAreUtc` (3.3.12), `weekly` in the 3.3.14 form (X18), and `credentialStatus`, `statusMaxAgeSeconds` and `contractDigest` in the forms of 3.1 and 3.2, so a root built from an RoE can carry a status entry.
- **Pointer keys.** Every `services` key other than `default`, every `entryAddresses`, `targetSelectors` and `thirdPartyAuthorization` key, and every pointer inside `hardDenyCategories` is an exact RFC 6901 pointer: a decimal index with no leading zero, and no trailing `/`. Each names an existing entry of the right list:
  - `services` and `thirdPartyAuthorization`: `/targets/domains/N`, and for `services` also `/targets/ip_ranges/N`;
  - `entryAddresses`: a `/hard_deny_list/N` or `/asset_criticality/assets/N` entry that needs addresses;
  - `targetSelectors`: `/hard_deny_list/N/target`;
  - `hardDenyCategories`: a `/hard_deny_list/N` entry.

  Anything else is `roe_unsupported_value` at `/extras/<member>/<key>`, so a mistyped key never falls back to `default`. A key that is itself a pointer is escaped in a path by RFC 6901 (`/` as `~1`, `~` as `~0`): a bad `services` key `/targets/domains/01` is refused at `/extras/services/~1targets~1domains~101`.
- A missing required extra is its `missing_*` code with the path `/extras/<member>`. One exception: an entry that needs addresses and has no `entryAddresses` key is `missing_entry_addresses` at the entry's RoE path (`/hard_deny_list/1`), as `missing_services` is. Nothing is defaulted. Unknown extras are `unknown_member`.
- Every grant path that came from the extras is in the report's `fromExtras` and the signed `authorization.fromExtras`. In a sub-grant these pointers still refer to the root grant, because `authorization` is kept equal.

| RoE path | Grant path | Note |
|---|---|---|
| `engagement_id`, `roe_version`, `engagement_model`, `customer_reference` | the same names, camelCase | |
| `authorization.customer`, `.asset_owner`, `.approval_reference`, `.approvers[]` | `authorization.customer`, `.assetOwner`, `.approvalReference`, `.approvers` | |
| `authorization.valid_from`, `.valid_until` | `validFrom`, `validUntil` | converted to `Z` |
| `temporal_boundaries.timezone`, `.start_time`, `.end_time` | `window.timeZone`, `.start`, `.end` | offsets checked as in 3.3.12; local readings reported |
| `temporal_boundaries.maintenance_windows[]` | `window.pauses` | only `action: pause`; another value, or none, is `roe_unsupported_value` at the `action` path |
| `temporal_boundaries.maximum_run_duration_minutes` | `window.maxRunMinutes` | |
| `authority_delegation_matrix.*` | `authorization.delegationMatrix` | all five or none |
| `targets.domains[]` | domain selectors | rules below |
| `targets.ip_ranges[]` | `ipRange` selectors | |
| `asset_criticality.*` | `assetCriticality` | a target string is read as prefix, address, then name (3.3.2) |
| `hard_deny_list[]` | `hardDeny` | the same reading; a name becomes `name_and_subdomains` (`widened_deny`) |
| `allowed_actions`, `prohibited_actions`, `requires_explicit_human_approval` | `actions.allowed`, `.prohibited`, `.requireHumanApproval` | |
| `rate_limits.*` | `rateLimits.*` | `health_degradation_stop_threshold` is a fraction with at most 4 places, converted exactly from its JCS text (`0.2` is 2000), never by float multiplication; more places are `roe_unsupported_value` |
| `escalation_contacts[]` | contacts, role `escalation` | each entry a contact string, or an object with exactly `name` and `contact`, both text, whose `contact` is carried and whose `name` pointer goes in `notCarried`; any other shape is `roe_unsupported_value`, and the detail shows both forms |
| `kill_switch_contacts[]`, `incident_and_stop_conditions.kill_switch_contacts[]` | contacts, role `kill_switch` | the same two forms; identical contacts merged and reported |
| `incident_and_stop_conditions.legal_escalation_contact` | contacts, role `legal` | with no `escalation` or `legal` contact anywhere, the code is `missing_escalation_contacts` at this path |
| `incident_and_stop_conditions.stop_on_*` | `stopConditions.*` | `true` written, `false` left out |
| `timeout_behavior.*_risk` | `escalation.timeoutBehavior.*Risk` | a missing or empty object, and a missing level inside one, is filled with `pause_and_escalate` (3.3.16) |

**Domain entries.** A missing `wildcard_policy` is `missing_wildcard_policy`, because SE-003 says wildcard policies "MUST be explicitly specified". A name starting `*.` goes only with `single_level`, read on the rest of the name, and `single_level` goes only with a name starting `*.`. Any other pairing is `wildcard_policy_conflict`. The template has no field for `thirdPartyAuthorization`, so the extra of that name carries it. An RoE that names a third party's host without it is refused (`third_party_unapproved`). An `all_subdomains` entry without `approval_reference` or `max_depth` is `wildcard_unapproved` or `missing_max_depth` at the RoE path.

A missing required RoE field gives the code of the grant field it maps to, with the RoE path. E1 uses the template's full YAML example; its shorter JSON example lacks required fields and is refused with the first one's code.

**JSON only.** The core does not read YAML or XML. YAML 1.1 loaders read `0300` as octal and unquoted timestamps as dates, the traps this item removes. XML has no single mapping to this shape (attributes or elements, repeated elements as lists) and brings entity expansion. The docs show a strict conversion to JSON with a YAML 1.2 core-schema loader.

### 3.11 Pinned data

Three data sets are pinned per core release: the IANA time zone database, the Public Suffix List and the cloud metadata table.

- **One source. Decided by the lead, owner may overrule (V18).** Protocol time logic lives only in the core. No wrapper, compiler or test oracle computes local time from the host's zone data. Python property tests never use `zoneinfo` as a check.
- **Recorded.** The builder writes `dataVersions` from the core it runs on. A sub-grant's versions are never older than its parent's (`sub_grant_older_data`). Every decision carries the running core's versions.
- **Zone data** is used by the builders and the validator only: names, offset checks, and the offset schedule. Decisions read the grant's recorded schedule. A difference under newer or older data refuses the grant (3.3.12).
- **The Public Suffix List** is used by the builders and the validator. A newer list can refuse an old grant only for a real new problem: a wildcard whose name became a public suffix, or a new suffix within an allow wildcard's reach. A core whose list is older than the grant's refuses the grant (`public_suffix_list_outdated`), so the refusal points at the data and never at the grant. The third-party check runs in the builders only, so a suffix joining or leaving the private section never refuses a signed grant.
- **The metadata table.** A core whose table version is lower than the grant's refuses the grant (`cloud_metadata_outdated`), because it could miss an endpoint. A newer table applies its own entries at decision time, and at validation too: a grant whose allow selector is exactly a new table entry is refused (`metadata_endpoint_in_scope`).
- A newer release never accepts a grant an older release refused for the client, because the client signed only what its builder accepted.
- **Updating data** is a core release with regenerated vectors and a changelog line. The generator refuses to run when the core's versions differ from `versions.json`.

## 4. Error codes

Every refusal is `{"code", "path", "detail"}`, plus `index` in chains and `documentId` whenever the document names itself: the grant's `id`, or for an RoE `engagement_id@roe_version` (`"eng-2026-001@1"`). The document ID is read first, before any other check, and attached whenever it is valid. `code` is a stable snake_case string, `path` an RFC 6901 pointer, `detail` plain English that says what to fix. Vectors compare `code`, `path` and `documentId`. A core test collects every code and refuses collisions with existing core codes; a code listed in two groups (`address_range_forbidden`, `time_invalid`, `kind_not_in_profile`) has one meaning. `json_invalid` means the text is not JSON (for YAML or XML the detail points to the documented conversion); `trust_input_invalid` means a malformed `actor`, `verificationSkewSeconds`, `requireSuites`, `keys` or `statusLists`.

| Group | Codes |
|---|---|
| Parsing and shape | `json_invalid`, `not_an_object`, `duplicate_member`, `too_large`, `too_deep`, `unknown_member`, `wrong_type`, `not_canonical`, `list_too_long`, `duplicate_entry` |
| Envelope | `missing_context`, `context_invalid`, `missing_type`, `type_invalid`, `missing_id`, `id_invalid`, `missing_issuer`, `did_invalid`, `missing_valid_from`, `missing_valid_until`, `validity_inverted`, `missing_credential_subject`, `missing_operator`, `grant_to_self`, `missing_engagement_profile`, `profile_unsupported`, `missing_engagement` |
| Required fields (E1) | `missing_engagement_id`, `missing_roe_version`, `missing_engagement_model`, `missing_data_versions`, `missing_authorization`, `missing_customer`, `missing_approval_reference`, `missing_delegation_matrix_member`, `missing_window`, `missing_time_zone`, `missing_window_start`, `missing_window_end`, `missing_window_offsets`, `missing_targets`, `missing_target_assets`, `missing_services`, `missing_nat64_prefixes`, `missing_entry_addresses`, `missing_hard_deny`, `missing_hard_deny_categories`, `missing_deny_category`, `missing_asset_criticality`, `missing_default_criticality`, `missing_actions`, `missing_allowed_actions`, `missing_prohibited_actions`, `missing_action_classes`, `missing_autonomy_level`, `missing_rate_limits`, `missing_per_target_rps`, `missing_global_rps`, `missing_escalation`, `missing_escalation_contacts`, `missing_timeout_behavior`, `missing_status_max_age`, `missing_wildcard_policy`, `missing_member` |
| Values | `text_invalid`, `token_invalid`, `digest_invalid`, `criticality_unknown`, `default_below_production`, `autonomy_level_unknown`, `action_listed_twice`, `action_class_missing`, `action_class_listed_twice`, `engagement_model_unknown`, `contact_role_unknown`, `timeout_value_unknown`, `deny_category_unknown`, `deny_category_value_unknown`, `deny_category_mismatch`, `data_version_invalid`, `clock_skew_invalid`, `cloud_metadata_outdated`, `public_suffix_list_outdated`, `entry_addresses_invalid`, `nat64_prefix_invalid`, `credential_status_invalid`, `equal_entries_overlap`, `action_class_token_unknown`, `kind_not_in_profile` (a cloud or repository selector or RoE section, which profile 2 covers, 3.3.9) |
| Builders only | `allow_inside_deny`, `third_party_unapproved` |
| Names | `host_empty`, `host_too_long`, `host_trailing_dot`, `host_not_ascii`, `host_empty_label`, `host_label_too_long`, `host_bad_label`, `host_bad_a_label`, `host_deviation_character`, `host_single_label`, `host_numeric_tld`, `host_special_use`, `host_is_address` |
| Selectors | `wildcard_position`, `wildcard_policy_unknown`, `selector_form_not_allowed`, `wildcard_public_suffix`, `wildcard_spans_public_suffix`, `wildcard_unapproved`, `third_party_not_exact`, `approval_not_allowed`, `missing_max_depth`, `max_depth_invalid` |
| Addresses | `address_invalid`, `address_ipv4_nonstandard`, `address_zone_id`, `address_bracketed`, `address_ipv4_mapped`, `address_embeds_ipv4`, `prefix_invalid`, `prefix_length_invalid`, `prefix_host_bits_set`, `address_range_forbidden`, `special_range_unacknowledged`, `range_class_unknown`, `metadata_endpoint_in_scope` |
| Services | `services_not_applicable`, `missing_ports`, `ports_not_applicable`, `port_invalid`, `protocol_unknown` |
| Time | `time_invalid`, `time_offset_out_of_range`, `time_offset_unknown`, `time_fraction_not_allowed`, `time_offset_mismatch`, `time_zone_unknown`, `time_zone_fixed_offset`, `time_zone_legacy_name`, `time_zone_offset_unsupported`, `time_zone_data_outdated`, `time_zone_rules_changed`, `window_inverted`, `window_outside_validity`, `weekly_invalid`, `weekly_empty`, `weekly_empty_arc`, `weekly_ambiguous_arc`, `pause_inverted`, `pause_outside_window` |
| Proofs | `proof_missing`, `proof_purpose_invalid`, `proof_method_not_issuer`, `proof_created_missing`, `proof_created_in_future`, `proof_expires_not_allowed`, `suite_refused`, `suite_required_missing`, `proof_invalid`, `key_unavailable`, `key_mismatch`, `issuer_keys_unpinned` |
| Chains, trust and inputs | `chain_empty`, `chain_too_long`, `sub_grant_needs_chain`, `parent_digest_missing`, `parent_digest_mismatch`, `chain_issuer_mismatch`, `chain_cycle`, `trusted_root_missing`, `trusted_root_invalid`, `trusted_root_key_conflict`, `chain_root_untrusted`, `chain_root_unexpected`, `chain_actor_mismatch`, `chain_leaf_unexpected`, `grant_revoked`, `grant_suspended`, `status_unavailable`, `status_stale`, `resolutions_invalid`, `trust_input_invalid`, `target_missing_time` |
| Narrowing (E5) | `sub_grant_changes_engagement`, `sub_grant_older_data`, `sub_grant_widens_time`, `sub_grant_widens_assets`, `sub_grant_widens_ports`, `sub_grant_widens_protocols`, `sub_grant_widens_ranges`, `sub_grant_drops_deny_entry`, `sub_grant_lowers_criticality`, `sub_grant_widens_actions`, `sub_grant_widens_autonomy`, `sub_grant_widens_rate`, `sub_grant_weakens_escalation` |
| Target parse (decision reasons) | `target_missing_member`, `target_port_not_applicable`, `name_bound_without_host`, `name_bound_not_applicable`, `aliases_without_host`, `kind_not_in_profile` (a cloud or repository target member, 3.3.9), and the name, address, port and time codes above |
| Decision reasons | `metadata_endpoint`, `hard_denied`, `time_invalid`, `outside_validity`, `outside_window`, `outside_weekly_hours`, `in_pause`, `run_start_invalid`, `run_spans_pause`, `run_too_long`, `asset_not_allowed`, `alias_out_of_scope`, `protocol_not_allowed`, `port_not_allowed`, `address_range_forbidden`, `address_reserved_anycast`, `address_special_not_allowed`, `address_not_resolved`, `address_not_in_prefixes`, `action_prohibited`, `action_not_listed`, `critical_prohibits_action`, `action_requires_approval`, `critical_asset_requires_escalation`, `exploitation_requires_approval`, `autonomy_exceeds_grant`, `target_incomplete` |
| RoE mapping | `roe_unsupported_value`, `roe_section_not_carried`, `roe_waiver_invalid`, `wildcard_policy_conflict` |
| Report notes (never refusals) | `special_range_acknowledged`, `metadata_in_selector`, `issuer_host_in_scope`, `third_party_selector`, `shared_address_deny`, `addresses_unknown`, `names_without_address_match`, `criticality_never_effective`, `root_needs_new_version` |

New codes and public functions appear in the generated developer reference (`python3 scripts/reference/build_all.py`), as `CONTRIBUTING.md` requires.

## 5. Narrowing and ordering rules

`checkSubGrant(parent, child)` validates both, checks the binding (`parent_digest_*`, `chain_issuer_mismatch`), then checks these dimensions in order; the first failure names the code. Each rule is sound: it never accepts a child that allows a target the parent does not, or that answers any target more weakly.

| Dimension | Rule | Code |
|---|---|---|
| Engagement identity | `engagementProfile`, `engagementId`, `roeVersion`, `engagementModel`, `customerReference` (both absent or equal), `authorization` (JCS-equal), `window.timeZone` and `targets.nat64Prefixes` unchanged. | `sub_grant_changes_engagement` |
| Data versions | Each at least the parent's, in the order of 3.3.16. | `sub_grant_older_data` |
| Time | `validFrom` and `window.start` no earlier; `validUntil` and `window.end` no later; weekly minutes a subset (absent is the whole week); the part of each parent pause inside the child's `[window.start, window.end)` lies inside a child pause; `maxRunMinutes` present when the parent's is, and no larger; `minClockSkewSeconds` at least the parent's; `statusMaxAgeSeconds` present when the parent's is, and no larger. `window.offsets` is derived and validated in each grant on its own. Each grant checks a run against its own bounds (section 6), so a parent pause before the child's window needs no copy. | `sub_grant_widens_time` |
| Assets | Every child allow selector lies inside the parent's allow set by shape (table below). Then every protocol and port it allows is allowed there by the parent: for a domain, by the union of the parent selectors containing it; for a block, by the parent blocks whose services hold all of the child's. `requireAddressMatch` is kept when the child has an allow domain selector. | `sub_grant_widens_assets`, `sub_grant_widens_protocols`, `sub_grant_widens_ports` |
| Acknowledged ranges | A subset. | `sub_grant_widens_ranges` |
| Hard deny | Every parent entry is in the child unchanged. The child may add entries, but not one whose merge would change a parent entry (3.3.10). `hardDenyCategories` is JCS-equal. | `sub_grant_drops_deny_entry` |
| Criticality | (a) The child's default is at least the parent's. (b) Every parent entry has a matching child entry at a level at least as high. When the parent's entry is at or above the parent's default, the child's is at or above the child's default. "Matching" means one of two things. Either written the same, `addresses` or `addressesUnknown` included. Or, for a child entry at or above the child's default, the parent's target, unchanged (a name is lowered in every role, 3.3.1), with addresses as follows. When the parent's entry was at or above the parent's default, the child's `addresses` cover every block of the parent's; the child carries `addressesUnknown` only where the parent did; it may replace `addressesUnknown` with `addresses`, never the reverse. When the parent's entry was below the parent's default, it had no addresses, and the child that raises it may carry any `addresses` or `addressesUnknown`, because extra ones only raise more. (c) Every other child entry is at least the parent's default. | `sub_grant_lowers_criticality` |
| Actions | `allowed` a subset; `allowed` plus `requireHumanApproval` a subset of the parent's; the parent's `prohibited` a subset of the child's; every child class token sits in the same class in the parent. | `sub_grant_widens_actions` |
| Autonomy | `L1` < `L2` < `L3` < `L4`, no higher. | `sub_grant_widens_autonomy` |
| Rates | Every parent limit present, no higher. Lower back-off and stop thresholds react sooner, so lower is stricter. The root's limits hold across every chain under it (3.2). | `sub_grant_widens_rate` |
| Escalation | `contacts` and `timeoutBehavior` JCS-equal; every parent stop flag kept. Item 14 reads approval authority from the root's contacts and delegation matrix. | `sub_grant_weakens_escalation` |

**Why the criticality rules hold.** In profile 1 an entry's target matches the same names and addresses in either role. An entry at or above the default also matches the addresses it lists. Take any identifier.

- If parent entries match it, take the highest, E. E matched it by its target or, at or above the parent's default, by a listed address. By (b), E's child entry keeps E's target, and when E was at or above the default it keeps every block E listed. So it matches the same identifier, at a level at least E's, and the child's level is at least the parent's.
- If no parent entry matches it, the parent gave its default. A child entry that matches it is either a new entry, at least the parent's default (c), or a parent target in the at-or-above role, at least the child's default. With no match, the child's default applies (a). Either way the level is at least the parent's default.

So no identifier's level drops, the target's effective level never drops, and the fixed action rules never loosen. The second half of (b) matters: without it, a parent entry at or above the default could become a below-default child entry, and a new child entry at a level between the two could then lower an identifier. The address rule matters too: without it, a child could swap a critical entry's addresses for other blocks, and a target reached only by a listed address would drop to the default.

**Asset containment** (shape only). `depth(c, p)` is how many labels `c` has beyond `p`.

| Child | Inside parent when |
|---|---|
| domain `exact_only c` | parent `exact_only c`; or `single_level p` with `c` one label plus `p`; or `all_subdomains p` with `c` ending `.p` and `depth(c, p) <= maxDepth` |
| domain `single_level c` | parent `single_level c`; or `all_subdomains p` with `c` equal to `p` or ending `.p` and `depth(c, p) + 1 <= maxDepth` |
| domain `all_subdomains c` | parent `all_subdomains p`, `c` equal to `p` or ending `.p`, and `depth(c, p) + child maxDepth <= parent maxDepth` |
| `ipRange` | inside the smallest cover of the parent blocks whose services hold all of the child block's; this test is exact |

A wildcard child covers names at some depth with every possible label, and only one selector anchored at the same name or above can cover those, so containment in one parent selector is complete. The child must validate on its own, so every value rule applies to its entries too.

**Ordering scales:** autonomy `L1` < `L2` < `L3` < `L4`; criticality `non_production` < `production` < `unknown` < `critical`; action status allowed < needs approval < prohibited or unlisted; decisions `allow` < `needs_approval` < `deny`; every numeric limit is a ceiling, and `minClockSkewSeconds` a floor.

## 6. Time handling

**The window.** At one instant, time allows testing only inside `[validFrom, validUntil)`, inside `[window.start, window.end)`, inside the weekly hours when given, and outside every pause. Every interval is half-open. Target times may carry nanoseconds; grant bounds are whole seconds; comparisons are exact integers.

**The zone** is required and from the accepted set (3.3.13). A window with no zone is refused (`missing_time_zone`) by the builders, the validator and the mapper (E7). SE-004's "Correct conversion from RoE specification timezone to UTC" is met by checking every written offset against the zone, refusing a zero offset that hides local time, converting a local time that names one instant, recording the offset schedule, and showing the signer every local reading.

**Weekly hours and daylight saving.** For an instant `t` inside the window, the core takes the offset of the last schedule entry at or before `t` (zero for `UTC`), adds it, and reads the local weekday and minute. `t` is inside the weekly hours exactly when that minute is inside an arc. Each instant has one local time, so a skipped hour has no instants, and a repeated hour inside an arc is inside both times. A fixed-offset reading gives wrong answers on the days after a change; these are the E7 vectors. The generator computes the expected answers with the pinned data:

| Zone, weekly hours | Instant | Local | Answer |
|---|---|---|---|
| `America/New_York`, Mon to Fri 09:00 to 17:00 | 2026-03-06T14:30:00Z | Fri 09:30 EST | allow |
| same | 2026-03-09T13:30:00Z | Mon 09:30 EDT (fixed -05:00 says 08:30) | allow |
| same | 2026-03-09T21:30:00Z | Mon 17:30 EDT (fixed -05:00 says 16:30) | `outside_weekly_hours` |
| `Europe/London`, Sun 01:00 to 02:00 | 2026-03-29T00:59:59Z | Sun 00:59:59 GMT | `outside_weekly_hours` |
| same | 2026-03-29T01:00:00Z | Sun 02:00 BST (01:00 to 02:00 skipped) | `outside_weekly_hours` |
| same | 2026-10-25T00:30:00Z | Sun 01:30 BST | allow |
| same | 2026-10-25T01:30:00Z | Sun 01:30 GMT (repeated hour) | allow |
| same | 2026-10-25T02:00:00Z | Sun 02:00 GMT | `outside_weekly_hours` |
| `Europe/London`, Sun 00:00 to 01:30 | 2026-10-25T00:45:00Z | Sun 01:45 BST | `outside_weekly_hours` |
| same | 2026-10-25T01:15:00Z | Sun 01:15 GMT (repeated hour) | allow |

`Australia/Lord_Howe`, `Pacific/Chatham` and `Pacific/Kiritimati` (+14:00) get their own vectors.

**When a zone's rules change.** From 2026-11-01, release 2026f keeps `America/Vancouver` on UTC-07:00, while 2025b says UTC-08:00 in winter. A grant built on 2025b records `-08:00` from 2026-11-01T09:00:00Z; a 2026f core recomputes `-07:00` and refuses it (`time_zone_rules_changed`). In tzdata 2022g, `America/Ciudad_Juarez` was split from `America/Ojinaga`, and the old name's schedule moved by an hour; a grant on the old name is refused the same way. In both cases the client issues a new grant, and the hours it signed never move silently.

**Offset limits (SE-004).** Every written offset is at most 14:00 either way, and `-00:00` is refused. Zone offsets beyond 14 hours or not whole minutes are refused when met. An instant whose skew scan or local reading falls outside the representable range is a deny decision with `time_invalid`.

**Clock skew.** The skew used is the largest of the target's `clockSkewSeconds` and every grant's `minClockSkewSeconds`. It is applied inward: a time is allowed only if every instant from `t - skew` to `t + skew` would be. The core checks both ends, every whole UTC minute, and every bound in between: validity, window, pause and weekly edges, and each `window.offsets` instant. That is complete because offsets are whole minutes. Weekly hours are read only for instants inside the window; the others are already `outside_window` (X21). When the scan fails at several instants for different reasons, the reason is the first one in step 3's list (3.8), whatever instant it came from. This differs on purpose from the credential verifier, whose skew widens validity. The target's skew never reaches verification (3.7).

**Runs.** `runStartedAt` follows the grammar of `time`.

- A run that starts after `time` is `run_start_invalid`.
- A run that starts before the grant does is `run_start_invalid` too: `runStartedAt` must be no earlier than the later of the grant's `validFrom` and `window.start`. Each grant checks its own bounds, so a run that began under a parent before a child's window is a new run for the child. A14-1 and A16-11 already carry the new run.
- **No resume after a pause (SE-004 verification 6: "System doesn't automatically resume after pause without re-authorization").** If a pause ends after `runStartedAt` and at or before `t + skew`, the decision is `run_spans_pause`. A grant pause is a pause in SE-004's sense, because the template's maintenance window carries `action: pause`. The run after it needs a fresh operator approval (A14-1), and the gateway supplies the run start (A16-11).
- **A weekly closure ends a run. Decided by the lead, owner may overrule (Y5).** When a grant has `weekly`, every instant from `runStartedAt` to `t + skew` must lie inside the weekly hours, else `run_spans_pause`. Local time comes from the recorded schedule, as it does for weekly hours. The canonical split at Monday 00:00 is neither a closure nor an opening. A closure is the edge of the hours the client signed, not a pause. The next opening starts a new run, which the operator's standing approval may cover until its stated end, the start of a pause of any grant of the chain, an unplanned stop or a scope change (A14-1, A16-11). The lifecycle trail records each run's start and end (A4-4).
- The run limit is half-open: `(t + skew) - runStartedAt < maxRunMinutes * 60` seconds, else `run_too_long`.
- With pauses, `weekly` or `maxRunMinutes` and no `runStartedAt`, `unchecked` lists `runStart`.

**The edges of the current opening (`timeEdges`).** Items 14 and 16 need to know when an opening starts and when it ends. They ask the core, because no other component computes local time (V18).

- `timeEdges` takes the `verifyChain` inputs, a `time`, an optional `runStartedAt` and an optional `clockSkewSeconds` (0 to 120, default 0, else `clock_skew_invalid`, as for a target). It verifies first, as `inScope` does, and a verification failure is an error.
- S is the largest of `clockSkewSeconds` and every grant's `minClockSkewSeconds`.
- Take the longest half-open interval `[a, b)` that holds `time` in which every instant lies inside every grant's validity and window, inside its weekly hours read through that grant's own recorded schedule, and outside every pause of every grant. With `runStartedAt`, `b` is no later than `runStartedAt` plus 60 times the smallest `maxRunMinutes` of the chain.
- `from` is `a`. `until` is `b` minus S seconds.
- It returns `{"opening": {"from": <time>, "until": <time>}}`. It returns `{"opening": null}` when the time step (3.8 step 3, without skew and without the run rules) refuses `time`, or when `until` is at or before `time`. So a run at its limit, or within S seconds of it, has no opening.
- Across a chain, `a` is the latest of the grants' own `a` and `b` the earliest of their own `b`, so the opening runs from the latest start to the earliest end. The opening is null when any grant's own opening is null.
- Both are target times with `Z`. Only `until` can carry a fraction, and only from `runStartedAt`. A fraction is written with no trailing zeros (`.25Z`, never `.250Z`).
- `inScope`, with the same skew and run start, refuses at `until`. So a clock that is off by up to S seconds never tests past an edge.

The opening is a set of instants, not a list of arcs, so the Monday split never shows in it. With no skew, in `Europe/London`, an arc `sun 01:30` to `sun 02:00` on 2027-10-31, when the clocks go back at `01:00Z`, gives two openings: `00:30Z` to `01:00Z`, and `01:30Z` to `02:00Z`.

**Data versions.** **Decided by the lead, owner may overrule (V18).** The pinned release (2026f in the `jiff-tzdb` 1.0.0 crate today) is reported by `dataVersions`, recorded in each grant and decision, and checked as 3.11 says.

## 7. Threat model

| Who | Controls | Wants | What stops them |
|---|---|---|---|
| The testing agent, possibly steered by target content | Target strings, timing, its own key, its sub-grants, content on in-scope hosts | To reach something out of scope | Verification on every decision with every issuer's keys pinned and the actor bound; trust and enforcement inputs the target cannot set; canonical parsing that refuses what it cannot judge (trailing dots, deviation characters, IPv4 spellings, IPv4 inside IPv6, zone IDs); deny first on every identifier; a host tested only at an address its own resolution gives; the metadata deny; forbidden and special addresses; strictest-wins; narrowing-only sub-grants |
| The operator | Its key, its sub-grants, often the key bundle | Wider scope, or approval routed to itself | No client key; the trusted root carries the client's keys and pins the engagement; a sub-grant cannot stand alone; every dimension checked, contacts included |
| A sub-agent | Its key, its sub-grants, the chain it presents | Widen by omission, `null`, a new zone, a dropped deny entry or pause, or a cut chain | Every field required; `null` refused; zone kept; deny and pauses kept; the last grant bound to the actor |
| The target side | DNS for in-scope names, responses | An in-scope name reaching a denied, internal, metadata or loopback address, or a CNAME out of scope | Address and aliases required; the host's own resolution required, and the address must be in it; every known name of an address checked; domain deny and raising entries list their addresses; a shared-address exception only through the client's mark, which names the shared hosts, ports and addresses, on a name-bound TCP connection and with the gateway's own resolution; forbidden ranges; special addresses only inside matching prefixes; the metadata table; every alias checked |
| A client making a mistake | The grant's content | Nothing malicious | Refused at build with a fix in the detail: a wildcard reaching a public suffix, local time written with `Z`, a legacy zone, a backwards arc, an empty schedule, `0.0.0.0/0`, host bits, no zone, a misspelt or unclassed action token, a default below production; the report shows every rewrite and local reading |
| An older or generic verifier | Nothing | | A type no existing verifier accepts; unknown members and profiles refused |
| A holder of an old grant or status list | The bytes | Reuse elsewhere, later, or after revocation | Validity; actor binding; the engagement and minimum RoE version pinned; status checked with an age limit |
| A proof stripper | The proof set | Keep only a classical proof | A known post-quantum key makes its proof required |
| A component on changed data | Its core release | Nothing malicious | The offset schedule refuses changed zone rules; an older metadata table refuses; versions recorded in each decision |
| A canonicalization attacker | JSON text | Two readers seeing two scopes | JCS, duplicate members refused in the whole request, one canonical form per value, a total order per list, integers only, all parsing in one core |

The core never resolves DNS, opens a socket or reads a clock. The caller supplies `time`, `runStartedAt` and the identifiers, and the enforcement point supplies the trust inputs and `resolutions`. An honest clock error is covered by skew. A dishonest caller is handled by putting the decision at an enforcement point the agent does not control (items 7 and 16). It supplies time, run starts and identifiers (A16-1, A16-2, A16-11, A16-12, A16-16). It takes `action` only from item 13's record of the tool call, and `autonomyLevel` from that record or the operator's configuration, never from the agent (A16-17, A13-6). It logs each decision (A4-1).

## 8. What it will not do

- Resolve names, translate NAT64 or touch the network. Item 16 does (A16-1 to A16-3).
- Enforce anything. It answers; items 7 and 16 enforce.
- Prove domain ownership (item 15, A15-1).
- Scope API endpoints (SE-025) or credentials (SE-023). Those sections are waived by exact path and bound by `roeDigest`. An RoE that allows client-side agents (SE-022) is refused.
- Judge cloud resources or code repositories. Those are profile 2, and profile 1 refuses them (3.3.9).
- Hold a table of third-party address blocks (CDN, WAF, SaaS hosting). Item 16 checks allow prefixes against one at load (A16-18), and allowed hosts on SaaS hosting addresses at load and on every resolution (A16-23).
- Limit delegation depth or approval rights (item 12), or expand scope at autonomy level 4 (item 3).
- Download status lists (item 6 reports them; item 17 polls them).
- Express weekly hours in two zones. Two zones are two engagements.
- Accept Unicode host names, names with deviation characters, or legacy zone names in a grant or a target; read a local time with no offset, except a bound that names one instant in the zone (3.3.12); read YAML or XML.
- Express other protocols (ESP, SCTP) or single-label host names.
- Let a CNAME chain pass a name the grant does not allow. A client whose chain passes a shared or rotating CDN name allows each such name exactly (section 15).
- Rewrite a target, or fix a non-canonical signed grant.
- Pick up new zone, suffix or metadata data at run time.
- Change `vouch-kernel-rules/1`, or the generic grant chain, attenuation or verifier rules.
- Provide hosted operations, accounts, tenancy or billing.

## 9. The API in each language

One core module, `core/vouch-core/src/engagement/`, with one JSON entry point for the bindings and a second one for the scope preview only. Every SDK keeps only the host's jobs.

```rust
pub struct Refusal { pub code: &'static str, pub path: String, pub detail: String, pub index: Option<usize>, pub document_id: Option<String> }
pub struct Built { pub grant: Value, pub report: Value }
/// Set by the enforcement point (3.7).
pub struct Trust {
    pub trusted_root: Value,            // {issuer, engagementId, minRoeVersion, verificationMethods?, rootDigest?, requireSuites?}
    pub actor: String,
    pub leaf_digest: Option<String>,
    pub require_suites: Vec<String>,
    pub verification_skew_seconds: i64, // 0 to 120
}
pub struct Decision { /* section 3.8 */ }
pub struct ScopePreview { /* section 3.8; no inScope, no decision */ }

pub fn build_grant(request: &Value) -> Result<Built, Refusal>;
pub fn build_sub_grant(parent: &Value, request: &Value) -> Result<Built, Refusal>;
pub fn grant_from_roe(roe: &Value, extras: &Value) -> Result<Built, Refusal>;
pub fn validate_grant(grant: &Value) -> Result<(), Refusal>;
pub fn engagement_digest(grant: &Value) -> Result<String, Refusal>;
pub fn prepare_signing(grant: &Value, options: &Value) -> Result<Value, Refusal>;
pub fn sign_grant(grant: &Value, ed25519_seed: &[u8], options: &Value) -> Result<Value, Refusal>;
pub fn check_sub_grant(parent: &Value, child: &Value) -> Result<(), Refusal>;
pub fn check_chain(grants: &[Value]) -> Result<(), Refusal>;
pub fn verify_chain(grants: &[Value], trust: &Trust, keys: &Value, status_lists: &Value, time: &str) -> Result<Value, Refusal>;
pub fn in_scope(grants: &[Value], trust: &Trust, keys: &Value, status_lists: &Value, resolutions: Option<&Value>, target: &Value) -> Result<Decision, Refusal>;
pub fn time_edges(grants: &[Value], trust: &Trust, keys: &Value, status_lists: &Value, time: &str, run_started_at: Option<&str>, clock_skew_seconds: Option<i64>) -> Result<Value, Refusal>; // section 6
pub fn evaluate_scope_unverified(grants: &[Value], resolutions: Option<&Value>, target: &Value) -> Result<ScopePreview, Refusal>;
pub fn data_versions() -> Value; // {timeZone, publicSuffixList, cloudMetadata}
pub fn data_sources() -> Value;  // {profile, publicSuffixListSha256, zoneListSha256, unicodeVersion, specialRangesSnapshot}
pub fn rules_json_text(request: String) -> crate::error::Result<Value>;
pub fn testing_rules_json_text(request: String) -> crate::error::Result<Value>; // the scope preview only
```

There is no single-grant `verify_grant` and no `in_scope` on a bare grant: a grant alone is a chain of one. Every public function that takes JSON carries `deep_guard!`.

**The JSON entry** (`engagement_rules`): `{"fn": <name>, ...arguments}` to `{"ok": value}` or `{"error": detail, "code", "path", "index"?, "documentId"?}`. Names: `buildGrant`, `buildSubGrant`, `grantFromRoe`, `validateGrant`, `engagementDigest`, `prepareSigning`, `signGrant`, `checkSubGrant`, `checkChain`, `verifyChain`, `inScope`, `timeEdges`, `dataVersions`, `dataSources`. Any other name, `evaluateScopeUnverified` included, is `unknown_member` at `/fn`. Trust inputs and `resolutions` are request members of their own, never members of `target`. So are `timeEdges`'s `time`, `runStartedAt` and `clockSkewSeconds`. A record may be given as a value (`request`, `grant`, `grants`, `parent`, `roe`) or as text (`requestText`, `grantText`, `grantsText`, `parentText`, `roeText`). The whole request text, and every text argument, is parsed with duplicate members refused. Wrappers pass text as an escaped string member and never splice it into the request. Unknown request members are refused.

**Records as text.** Each wrapper parameter that takes a record, the builder request included, accepts a string or a native object. A string, such as a file's contents, is passed unchanged as text. Only an object the host built in memory is passed as a value (3.9). `grant_from_roe`'s default of `roeText` (3.10) is one case of this rule. Each record is given exactly once: a request with both members of a pair (`grants` and `grantsText`, `request` and `requestText`, `grant` and `grantText`, `parent` and `parentText`, `roe` and `roeText`) is refused with `duplicate_member` at the text member.

**The scope-preview entry** (`engagement_testing_rules`) takes the same request shape and serves one name, `evaluateScopeUnverified`. Production wrappers never bind it. Each SDK's testing namespace binds it alone, so a production build cannot reach the scope preview through the production entry.

| Surface | Route | Names |
|---|---|---|
| WASM | `core/wasm/src/lib.rs` | `engagementRules(requestJson)`; scope preview `engagementTestingRules(requestJson)` |
| UniFFI (Swift, Kotlin) | `core/uniffi/src/lib.rs`, `vouch_core.udl` | `engagement_rules(request_json)`; scope preview `engagement_testing_rules(request_json)` |
| C ABI (.NET, C, C++, Java, Go) | `core/uniffi/src/c_api.rs`, cbindgen header | `char *vouch_engagement_rules(const char *request_json, char **err_out)`, freed with `vouch_string_free`; scope preview `vouch_engagement_testing_rules`, with the same shape |
| Python | `core/python/src/lib.rs` entry `engagement_rules`; `vouch/profiles/engagement/grant.py`; `testing.py` for the scope preview; an empty `[engagement]` extra | `build_grant`, `build_sub_grant`, `grant_from_roe`, `validate_grant`, `engagement_digest`, `prepare_signing`, `sign_grant`, `check_sub_grant`, `check_chain`, `verify_chain`, `in_scope`, `time_edges`, `data_versions`, `data_sources`, class `EngagementScope`; raises `EngagementRefused(code, path, detail)` from `vouch.exceptions`; decisions are a `ScopeDecision` dataclass |
| TypeScript | `packages/sdk-ts/src/engagement.ts`; the scope preview from a `testing` subpath only | `buildEngagementGrant`, `buildEngagementSubGrant`, `engagementGrantFromRoe`, `validateEngagementGrant`, `engagementDigest`, `prepareEngagementSigning`, `signEngagementGrant`, `checkEngagementSubGrant`, `checkEngagementChain`, `verifyEngagementChain`, `inScope`, `timeEdges`, `engagementDataVersions`, `engagementDataSources`, class `EngagementScope`; throws `EngagementRefusedError` |
| Go | `go-sidecar/internal/core/core.go` `EngagementRules`; package `go-sidecar/engagement`; scope preview in `engagementtest` | `BuildGrant`, `BuildSubGrant`, `GrantFromRoe`, `ValidateGrant`, `Digest`, `PrepareSigning`, `SignGrant`, `CheckSubGrant`, `CheckChain`, `VerifyChain`, `InScope`, `TimeEdges`, `DataVersions`, `DataSources`, type `Scope`; errors are `*engagement.Refusal` |
| Swift | `sdks/swift/Sources/VouchCore/Engagement.swift` | `VouchEngagement.buildGrant(_:)` and the same names in lower camel case, `EngagementScope`; scope preview in `VouchEngagementTesting`; throws `VouchEngagementError.refused` |
| JVM (Java) | `sdks/jvm/.../VouchEngagement.java`, JNA | the same names, `EngagementScope`; scope preview in `VouchEngagementTesting`; throws `VouchEngagement.Refused` |
| .NET | `sdks/dotnet/VouchCore/VouchEngagement.cs`, P/Invoke | the same names in Pascal case, `EngagementScope`; scope preview in `VouchEngagementTesting`; throws `EngagementRefusedException` |
| C and C++ | header `vouch_engagement_rules`; `sdks/cpp/include/vouch.hpp` namespace `vouch::engagement` | the same names in snake case, `vouch::engagement::scope`; scope preview in `vouch::engagement::testing`; throws `vouch::engagement::refused` |

**Absent values in each language.** Optional target members (3.8) use one absent form per language, and a wrapper never coerces it: Rust `Option<T>` (`None`); Python `None`; TypeScript `undefined`; Go a nil pointer, with no `omitempty` on any list; Swift and Kotlin optionals; Java `Optional<T>`; C# nullable types; C a null pointer; C++ `std::optional<T>`. Required lists (`aliases`) are plain list parameters. Shared wrapper vectors (section 10) fix the result for absent and empty members in all eight languages.

Fuzz targets in `core/vouch-core/fuzz/fuzz_targets/`, seeded from the vectors through `seed_corpus.py`: `engagement_grant`, `engagement_target`, `engagement_values`, `engagement_roe`, `engagement_sub_grant`, `engagement_verify`.

Cargo: a new `engagement` feature that `std` turns on. `jiff`, `jiff-tzdb` and the generated tables are `no_std` with `alloc`; if stage 4 finds the module will not build there, it becomes std-only and joins the std-only list in `nesting.rs`.

## 10. Vector plan

Folder `test-vectors/engagement-grant/`, written by the generators in `scripts/` (`gen_engagement_grant_vectors.py`, `gen_engagement_value_vectors.py`, `gen_engagement_time_vectors.py`, `gen_engagement_zone_names.py`, `gen_engagement_tables.py`, `gen_public_suffix_table.py`).

**Determinism.** Keys come from fixed public test seeds, `sha256("vouch-engagement-grant-vector:" + name)` for `client`, `operator`, `agent`, `subagent` and `stranger`. Every time is fixed: proofs and status lists use `created` `2026-04-17T12:00:00Z`, and ids are `urn:uuid:00000000-0000-4000-8000-0000000000NN`. No post-quantum proof is written into a compared file, because ML-DSA-44 is randomized; those cases are signed fresh and compared by outcome. The generator runs the core through `vouch._core`, refuses to run when `dataVersions` differ from `versions.json`, and a rerun gives no diff. Expected outcomes are written by hand, and the generator checks the core agrees before writing, so the vectors encode intent. Digests are recomputed with Python's `hashlib` over the core's JCS bytes. Local times are never computed with host zone data.

| File | Contents |
|---|---|
| `versions.json` | the value rules' data versions (`profile`, `publicSuffixList`, `specialRanges`, `cloudMetadata`, `ianaSpecialRegistries`, `separators`). The SHA-256 of `test-vectors/kernel-rules/vectors.json` (C2) is not in it yet. |
| `time/versions.json` | the time zone release, its sources and SHA-256, and the accepted, fixed-offset and legacy zone names |
| `names.json`, `selectors.json`, `addresses.json`, `prefixes.json`, `services.json`, `public-suffix.json` | the value rules (3.3.1 to 3.3.8), one file each |
| `grants.json` | the record layer, in four groups. `builds` and `signed` are the valid grants, unsigned and signed, with canonical text, engagement digest and, for Ed25519-only grants, `grant_digest` (E3). `equivalents` are the spellings that build to the same bytes (E2). `refusals` holds `{name, stage, input, expected}` per required field and per refused form (E1). The `refusals` and `canonical` labels on the cases below mean these two groups. There are no separate `refusals.json` and `canonical.json`. |
| `time/decisions.json`, `time/grant-times.json`, `time/schedules.json`, `time/weekly.json`, `time/windows.json`, `time/zone-names.json`, `time/zone-name-lists.json` | the time rules (3.3.12 to 3.3.15, section 6) |
| `time/openings.json` | `timeEdges` for one grant (section 6) |
| `roe-template.json` | At least ten RoE specifications, the template example first, covering IP ranges, names and U2's RoE form, each with its extras, the expected grant, report and `roeDigest` (E1, SE-001 verification 4). The template example is there twice: without the `/targets/cloud` waiver (refused, `kind_not_in_profile`) and with it (E1). |
| `verify.json` | chains, keys, trusted roots, actors, status lists, skew, and the result or refusal |
| `in-scope.json` | chain, trust inputs, `resolutions`, target and the whole expected decision, with `perGrant` for chain cases (E4, E6, E7). Every host target's `resolutions` hold its host, except in the cases that test a missing host. |
| `narrowing.json` | `{parent, child, expected}` and chain cases (E5) |
| `usability.json` | U1, U2 and U5: request, expected grant and report, and each target's expected decision (section 11) |
| `wrappers.json` | targets given through the typed methods with members absent and empty, the expected decision, and the immutability check (X19); a signed grant file holding `"perTargetRps": 10.0`, passed as a string (`wrong_type` in all eight languages); a request that gives one record both as a value and as text (`duplicate_member` at the text member) |
| `compat.json` | engagement grants and hybrids handed to existing verifiers, with their refusals (C1) |

`roe-template.json`, `verify.json`, `in-scope.json`, `narrowing.json`, `usability.json`, `wrappers.json` and `compat.json` are planned, not built yet.

**Adversarial cases** (file in brackets):

- **Names** (`canonical`, `in-scope`): `example.com.` and `EXAMPLE.com.` refused; `EXAMPLE.com` builds to `example.com` and matches as a target unrewritten; `example.com..`, `.example.com`; an alias with a trailing dot; `localhost`, `app.localhost`; a U-label; its A-label in capitals; a malformed `xn--` label; an A-label decoding to each separator in the generated set, U+FE12 included; the `faß` and final-sigma A-labels refused as `host_deviation_character` in entries and targets; `foo.0x1`, `foo.123`; the shorthand strings `"*."` (`host_empty`) and `"*"` (`wildcard_position`).
- **Public suffixes** (`refusals`): `*.co.uk` refused, `*.example.co.uk` accepted; `all_subdomains kawasaki.jp`; `single_level` on a name with a `*.name` rule, and on a name with a private-section rule one label below (stage 4 picks one from the pinned list); `name_and_subdomains` below the default on a suffix; `exact_only` under a private suffix refused without `thirdPartyAuthorization` and accepted with it; `thirdPartyAuthorization` on `single_level` (`third_party_not_exact`); `*.internal` refused as `host_single_label`; deny and raising entries `*.co.uk` refused (`wildcard_public_suffix`); a deny `name_and_subdomains` with list rules below its name accepted.
- **Depth** (`in-scope`, `narrowing`, `canonical`): `maxDepth` 2 against names one, two and three labels deep; `maxDepth` 1 refused; `maxDepth` 127 below `example.com` written as 121 (`max_depth_capped`); the allow pair `all_subdomains example.com` with `maxDepth` 127 and `approvalReference` `"a"`, and with 121 and `"b"` (`duplicate_entry`); `all_subdomains` on a 251-byte name written as `single_level`, and any wildcard on a 252-byte name refused (`selector_form_not_allowed`); `all_subdomains` on a 251-byte name with no `maxDepth` (`missing_max_depth`), and with `maxDepth` but no approval (`wildcard_unapproved`).
- **Addresses** (`canonical`, `in-scope`): `0300.0.2.1`, `0xc0.0.2.1`, `0xc0000201`, `3221225985`, `192.0.2.01`, `192.0.2` as addresses and as hosts; `2001:db8::010.0.0.1`; `fe80::1%eth0`, `fe80::1%25eth0`, brackets; `::ffff:192.0.2.1` and `::ffff:c000:201` as targets, resolutions and entries; the IPv4-compatible, SIIT, NAT64, 6to4 and Teredo forms; a deny entry `2000::/3` kept; a deny entry `64:ff9b::/96` refused; `2001:db8:64::c633:6407` under a listed translator prefix `2001:db8:64::/96`, and the ISATAP address `2001:db8:1:2:0:5efe:a14:2`, both `address_embeds_ipv4` as targets and `resolutions_invalid` in resolutions; an allowed `/64` split by services (accepted); a raising criticality prefix `2000::/3` kept, and a below-default one refused; an allow `2001:db8::/32` over that listed prefix refused; an allow and a deny `2001:db8:1:2:0:5efe::/96` (`address_embeds_ipv4`); a request with an allow name and no `nat64Prefixes`, and an IPv4-only request with no names and no `nat64Prefixes` (both `missing_nat64_prefixes`); `nat64Prefixes` with an IPv4 prefix, with `64:ff9b::/96`, and with `2001:db8::/32` beside `2001:db8:64::/96` (`nat64_prefix_invalid` twice, then `dropped_redundant`); deny `addresses` `["2002::/16", "2003::/16"]` judged as `2002::/15` (kept); a client's SIIT-DC prefix `2001:db8:a:64::/96` listed under an allow `2001:db8:a::/48` (the `/48` refused, `address_embeds_ipv4`), and the grant with the `/96` carved out, asked at `2001:db8:a:64::a14:205` (`address_embeds_ipv4`); `-0` in an integer member.
- **Prefixes** (`canonical`, `narrowing`): `10.0.0.0/8` with `10.1.0.0/16`; `/25` siblings merging; `10.0.0.128/25` and `10.0.0.64/26` sorted by number; unaligned neighbours staying two blocks; host bits; `0.0.0.0/0`, `::/0`, `224.0.0.0/4` and `ff02::/16` refused; `169.254.169.254/31` with `169.254.169.255/32` on other services, refused at build (`metadata_endpoint_in_scope`); the first and last addresses of a `/30`, `/31` and `/127` allowed; a child `/23` across a parent `/24`; `192.168.10.0/24` with and without a written `private_use` acknowledgement (the same bytes, with `special_range_acknowledged`), and `10.0.0.0/7` without one (`special_range_unacknowledged`); a grant whose list lacks a class a block acknowledges by itself (`not_canonical`).
- **Special and forbidden addresses** (`in-scope`): `0.0.0.0`, `255.255.255.255`, `240.0.0.1`, `224.0.0.251` behind an allowed host; `192.168.1.1` behind an allowed name with `private_use` acknowledged for another `/16`; an address in a private block opened only for UDP 53, asked on TCP 443 (`address_special_not_allowed`); `requireAddressMatch` with an address outside every prefix; an allow prefix over `100:0:0:1::/64` or `2001:4:112::/48` without its class (`special_range_unacknowledged`); the router anycast address `2001:db8:1:2::` inside an allowed `/48`, beside a deny of `2001:db8:1:2::1/128` (`address_reserved_anycast`), and the same with a `/128` allow prefix that names it (still `address_reserved_anycast`); an allowed `/64` whose `::1/128` adds TCP 22, so the canonical blocks hold `2001:db8:1:2::/128`, asked at `2001:db8:1:2::` on TCP 443 (`address_reserved_anycast`).
- **Metadata** (`refusals`, `in-scope`): each table entry as an exact allow prefix or name (`metadata_endpoint_in_scope`); `169.254.0.0/16` acknowledged (`metadata_in_selector`); each entry as a target address, host, alias and resolution name holding the address (`metadata_endpoint`); a grant recording table version 10 on a core with version 9 (`cloud_metadata_outdated`), and version 9 on a core with 10 (accepted).
- **Deny inside allow** (`in-scope`): an address deny inside an allowed `/24`; a name deny inside `all_subdomains`; an IPv6 deny inside a `/48`; an allowed host whose address is denied; a denied name as an alias; a denied name reached by address through `resolutions`, and without them (`target_incomplete`, with `missingResolutions`); the contract case, an address-only target in an allowed prefix whose name sits under a denied `name_and_subdomains` entry: with the entry's `addresses` listed (`hard_denied`), with `addressesUnknown` and the name in `resolutions` (`hard_denied`), and with `addressesUnknown` and no names (`allow`, `addressesUnknown: true`); a name pattern with neither (`missing_entry_addresses`), in a grant that allows names only too; an exact deny entry with neither (`missing_entry_addresses`); a `critical` `all_subdomains` entry reached by a listed address (`critical`). Weighted DNS: an allowed `198.51.100.0/24`, the exact deny `db.example.com` with `resolutions` showing only `198.51.100.10`, and the target `198.51.100.77` by address on TCP 5432: with `198.51.100.0/25` listed, `hard_denied`; with `addressesUnknown`, `allow` with `addressesUnknown: true`; the raising form, `exact_only db.example.com` at `critical` with the listed address, `critical_prohibits_action` for a `dataModification` token. A guest network: an allowed `10.0.0.0/8`, the exact deny `pacs.hospital.local` with `10.30.5.10/32` listed, `resolutions` giving it `[]`, and the target `10.30.5.10` by address on TCP 443 (`hard_denied`). A grant that allows names only, like U1, with the denied pattern `db.example.com` whose unresolved name `replica.db.example.com` sits on `api.example.com`'s front end at `203.0.113.20`, and the target `api.example.com` at `203.0.113.20`, TCP 443, without `nameBound`: with `addressesUnknown`, `allow` with `addressesUnknown: true`; with `203.0.113.20/32` listed, `hard_denied`. A client SIIT-DC prefix: an IPv4-only grant allowing `198.51.100.0/24`, the deny `db.example.com` with `addressesUnknown`, whose only record is `2001:db8:64::c633:6407`, and the target `198.51.100.7` by address: under `"none"`, `allow` with `addressesUnknown: true`; with `2001:db8:64::/96` listed and the resolution translated to `198.51.100.7`, `hard_denied`.
- **Resolutions** (`in-scope`, `verify`): unsorted, upper-case, duplicate, trailing-dot names and non-canonical addresses (`resolutions_invalid`); carrying-range addresses (`resolutions_invalid`), among them `db.example.com` at `::ffff:203.0.113.30`, which at `203.0.113.30` gives `hard_denied`; loose names: `pay_db.example.com` beside a `non_production` name on its address (`exploitation_requires_approval`), and `db_01.corp.example.com` under a denied pattern with `addressesUnknown` (`hard_denied`); a name neither form accepts (`resolutions_invalid`); `10.0.0.10` before `10.0.0.9` (`resolutions_invalid`); a host target whose host is missing (`target_incomplete`, with the host in `missingResolutions`); `API.example.com` at `192.0.2.10` on TCP 443 with `nameBound`, under a deny entry whose mark names `api.example.com`, TCP 443 and `192.0.2.10` (allow, pending the owner's answer), and the same with the host missing from `resolutions` (`target_incomplete`, `missingResolutions` `["api.example.com"]`); a host target whose host resolves elsewhere (`address_not_resolved`); a host reached through a CNAME, judged by the addresses at the end of the chain; 65 addresses for one name (`resolutions_invalid`); `addresses: []`; a protected name left out (`target_incomplete`); an extra name that matches a deny entry in another grant (applies); 40 names on one address (accepted); a host target with a denied, unprotected name on its address (`hard_denied`); an address-only target with aliases (`aliases_without_host`); a criticality name above the default reached by address (raises the level).
- **Shared addresses** (`in-scope`, `canonical`, `refusals`). The allow cases wait for the owner's answer (section 14). A `sharedAddress` deny name sharing an address with an allowed host, on TCP 443 with `nameBound` and the host in `resolutions` at that address (allow), and the same with the shared address in the entry's `addresses` (allow); the denied name itself as the host (`hard_denied`); the host at another address only (`hard_denied`); without `nameBound` (`hard_denied`); address-only (`hard_denied`); ICMP or UDP with `nameBound` (`name_bound_not_applicable`); SSH on TCP 22 without `nameBound` (`hard_denied`); no mark, with `nameBound` (`hard_denied`); `nameBound` without `host` (`name_bound_without_host`); the IdP's second name `sso.example.com`, and `zz9.example.com` under wildcard DNS, as the host under an `all_subdomains example.com` allow (`hard_denied`); U1's IdP entry, with `api.example.com` allowed on every TCP port, asked for `api.example.com` at `203.0.113.10` with `nameBound` on TCP 8443 (`hard_denied`) and on TCP 443 (allow); `api.example.com` listed in `hosts` while its exact allow selector is dropped beside `single_level example.com` (allow on TCP 443); a listed host on an unlisted port (`hard_denied`); `"sharedAddress": true` (`wrong_type`); an empty `tcpPorts` (`selector_form_not_allowed`); U1's IdP entry listing `203.0.113.10/31` with the mark's `addresses` `203.0.113.10/32`, and `api.example.com` and `idp.example.com` both resolving to `203.0.113.11`, asked at `.11` (`hard_denied`), the same with `addressesUnknown` in place of the entry's `addresses` (`hard_denied`), and asked at `.10` (allow); a mark without `addresses`, and a mark block outside the entry's `addresses` (`selector_form_not_allowed`); `tcpPorts` `["443", "444"]` and `["443-444"]` (one form; the unmerged one is `not_canonical` in the validator); a repeated host (`dropped_duplicate`); a host the entry itself matches (`selector_form_not_allowed`).
- **Wildcards** (`in-scope`): `*.example.com` against `example.com`, `evil-example.com`, `a.b.example.com.evil`, `a.b.example.com` (all `asset_not_allowed`) and `a.example.com` (allow); an alias outside the allow set (`alias_out_of_scope`).
- **Deny width** (`in-scope`, `roe-template`): `name_and_subdomains payments.example.com` against `db.prod.payments.example.com`; RoE `idp.example.com` against `login.idp.example.com`; RoE criticality `*.prod.example.com` at `critical` against `a.b.prod.example.com`. Each RoE entry carries an `entryAddresses` extra (`"unknown"` for the criticality entry).
- **Profile 2 kinds** (`refusals`, `in-scope`, `roe-template`): a `cloudAccount`, a `cloudResource` and a `repository` selector, each in `targets.assets`, `hardDeny`, `assetCriticality.assets` and a `targetSelectors` extra (`kind_not_in_profile`, with the path); one cloud target and one repository target (deny, `kind_not_in_profile`); the template RoE without the `/targets/cloud` waiver (`kind_not_in_profile`) and with it (E1); a profile-2 `engagementProfile` (`profile_unsupported`).
- **Criticality and actions** (`in-scope`, `refusals`, `narrowing`): a host at `production` with its address unlisted (the default); a host and address both at `non_production` (lowered); an alias at `non_production` on a `critical` host (stays critical); each cell of the fixed-rules table; a critical target with a token in `requireHumanApproval` (`critical_asset_requires_escalation`); a misspelt class token (`action_class_token_unknown`); an allowed token in no class (`action_class_missing`, the token named); a token in `exploitation` and `noImpact` (`action_class_listed_twice`); a `noImpact` token on each level; a `dataModification` and a `denialOfService` token in `allowed` on production (`exploitation_requires_approval`, the class in the detail); a class token no action list holds, in a root and in a child (`action_class_token_unknown`); a child that moves a token to another class (`sub_grant_widens_actions`); a child that no longer allows a token, asked with it (`action_not_listed`); the identity sub-grant of the template grant accepted.
- **Categories** (`refusals`, `canonical`): each key missing in turn; `listed` with no entry; one entry carrying two categories satisfying both; `none_in_scope` beside an entry with that category (accepted); the report's `hardDenyCategories` block, six groups in SE-009's words.
- **Builder checks** (`refusals`, `canonical`): an allow prefix as written inside a deny entry (`allow_inside_deny`), and inside a deny entry's `addresses` (`allow_inside_deny`); U2's split block inside a deny entry (accepted); two same-shape domain selectors merging by service union; `{22, 443}` and `{443, 8443}` on one name giving `{22, 443, 8443}`; two same-shape third-party selectors with different digests, and with one digest missing (`duplicate_entry`); `exact_only app.example.com` with `approvalReference` beside the same name without it (`duplicate_entry`); a third-party selector kept whole beside a wider one; `requireAddressMatch` in a grant with no allow domain selector (`dropped_redundant`, and `not_canonical` in the validator); a grant with allow prefixes and allow names and no `requireAddressMatch` (the note `names_without_address_match`).
- **Equal entries** (`canonical`, `narrowing`, `in-scope`): deny `[{10.0.0.0/25, "db"}, {10.0.0.128/25, "db"}]` and `[{10.0.0.0/24, "db"}]` build to the same bytes, and the unmerged form is `not_canonical` in the validator; with different reasons the pair stays two entries; `name_and_subdomains payments.example.com` (with `addresses`) beside `exact_only api.payments.example.com`, and `name_and_subdomains example.com` beside `exact_only db.example.com`, each pair with one reason (`equal_entries_overlap`), and with two reasons (both kept; a target at the exact name's address is `hard_denied`); the criticality form of the first pair at one level (`equal_entries_overlap`), and with the exact entry at `unknown` (both kept; `critical_prohibits_action` for a `dataModification` token); a domain entry whose `addresses` overlap an equal `ipRange` entry (`equal_entries_overlap`); criticality `single_level example.com` with `all_subdomains example.com`, and `exact_only example.com` with `all_subdomains example.com`, each at one level (merged into one entry); on a 251-byte name `n`, the `critical` inputs `exact_only n` with `all_subdomains n`, `exact_only n` with `single_level n`, and `name_and_subdomains n`, every entry listing `192.0.2.0/24`, all build to one `name_and_subdomains n` entry; criticality `[{10.0.0.0/24, critical}, {10.0.0.0/25, unknown}, {10.0.0.128/25, unknown}]` under the default `production`, and `[{10.0.0.0/24, critical}, {10.0.0.0/24, unknown}]` (both `duplicate_entry`); deny `[{10.0.0.0/24, "db"}, {10.0.0.0/25, "app"}, {10.0.0.128/25, "app"}]` (`duplicate_entry`); an allow `/24` over two equal deny `/25` entries (`allow_inside_deny`); a child that adds an entry merging with a parent entry (`sub_grant_drops_deny_entry`), or equal to one it overlaps (`equal_entries_overlap`); two deny entries on `idp.example.com` with different marks, and one with `addresses` beside one with `addressesUnknown` and the same reason (both `duplicate_entry`); `[{10.0.0.0/24, "db"}, {10.0.0.0/24, "db"}]` (one entry, `dropped_duplicate`).
- **Time** (`in-scope`, `canonical`, `refusals`): the section 6 table; winter offset on a summer date; New York local time written `Z`, and with `timesAreUtc`; one window start written in UTC, with its offset, and as local time with no offset (the same bytes); a fraction, `.000` included; Lord Howe, Chatham and Kiritimati; `-00:00`; `23:59:60Z`; inward skew at a window edge and across a change; the grant's minimum skew; the Vancouver and Ojinaga grants refused under newer data; a New York `effectiveFrom` written `Z` (built, no rewrite), and a New York vendor's `effectiveFrom` written `-05:00` under a London engagement (built, `converted_to_utc`), each with its local reading in the report; `validFrom` written with `+05:30` (`converted_to_utc`); a London `validFrom` `2027-03-22T18:00:00` with no offset (built `2027-03-22T18:00:00Z`, `converted_to_utc`); a New York `validFrom` `2026-11-01T01:30:00` (`time_invalid`, repeated at `05:30Z` and `06:30Z`); a request with no window and a fractional `effectiveFrom` (`time_fraction_not_allowed`, not `missing_window`); a request carrying `window.offsets`, through `buildGrant` and `buildSubGrant` (`dropped_redundant` with empty `grantPaths`); a sub-grant of a New York grant that copies `Z` bounds without `timesAreUtc` (accepted); a sub-grant whose window starts after the parent's pauses (the copied pauses dropped); a skew scan failing at `t - skew` for weekly hours and at `t + skew` for the window (`outside_window`, the first in step 3's list); a `UTC` grant with `offsets` (`not_canonical`); a non-UTC grant without them (`missing_window_offsets`); an instant at the range edge; `validAtTime` at exactly `validUntil` (false); a bound with no offset and a fraction (`time_invalid`); a New York bound with no offset under `timesAreUtc` (`time_invalid`); a sub-grant request that repeats the parent's `Z` bound without `timesAreUtc` (accepted as copied).
- **Zones and weekly** (`refusals`, `canonical`): no zone, empty, `null`, unknown, wrong capitals, `Etc/GMT+5`, `EST`, `EST5EDT`, `Factory`, `US/Eastern`, `Pacific/Samoa`, `Asia/Calcutta`; `Etc/UTC` written `UTC`; `Europe/Amsterdam` kept apart from `Europe/Brussels`; `fri 22:00` to `fri 06:00`; wrapping arcs; `sun 24:00`; `mon 24:00` as an arc and `24:00` as a shorthand `start` (`weekly_invalid`); shorthand `mon` `09:00` to `24:00` (built `mon 09:00` to `tue 00:00`), `sun` `00:00` to `24:00` (built `sun 00:00` to `sun 24:00`), and all seven days `00:00` to `24:00` (the whole week, so no `weekly`); empty `weekly` and empty `days`; arcs and shorthand objects mixed in one `weekly` list; 147 shorthand items that give 1029 arcs after merging (`list_too_long`); 1025 identical pauses (one pause, `merged`).
- **Runs** (`in-scope`, `narrowing`): a run across a pause (`run_spans_pause`); a new run after it (allow); exactly `maxRunMinutes` (`run_too_long`); a run across a weekly closure (`run_spans_pause`), and across the Monday 00:00 split (allow); a grant with `weekly` and no `runStartedAt` (`target_incomplete`, `runStart`); a run that started before the grant's `window.start`, and a chain whose run began under the parent before the child's window (`run_start_invalid`).
- **Openings from `timeEdges`** (`time/openings`): `Europe/London` with the arc `sun 01:30` to `sun 02:00` on 2027-10-31, asked at `00:45Z` (`00:30Z` to `01:00Z`), at `01:15Z` (null) and at `01:45Z` (`01:30Z` to `02:00Z`); arcs `sun 22:00` to `sun 24:00` and `mon 00:00` to `mon 02:00`, asked on Sunday at 23:00 local (one opening, Sunday 22:00 to Monday 02:00); a `maxRunMinutes` cut; a pause end as `from`; a child window that starts mid-arc as `from`; the skew cut at a window end, a pause start and the run cap, with `from` unchanged.
- **Required fields and RoE** (`refusals`, `roe-template`): each required member removed, from the grant and from the RoE, including the legal contact; a required member of each list entry and nested object removed (`missing_member` at the member's path); extras without services, autonomy, classes, categories, NAT64 prefixes or entry addresses; `services` with no network targets; a `services` object with lists by pointer; a `weekly` extra; an RoE `hard_deny_list` entry `10.20.2.0/23` mapped as a prefix; `targetSelectors` with a cloud resource or a repository (`kind_not_in_profile`); `targetSelectors` that turn the deny of `10.20.3.0/24` into `exact_only vlan.example.com`, or override a criticality target (`roe_unsupported_value`); a `maintenance_windows` entry with no `action` (`roe_unsupported_value`); a `services` object with the mistyped key `/targets/domains/01` beside a `default`, and with `/targets/domain/1` and `/targets/domains/0/` (`roe_unsupported_value`, the first at `/extras/services/~1targets~1domains~101`); an exact `targetSelectors` entry with no `entryAddresses` key (`missing_entry_addresses` at the entry's RoE path); an allowed token missing from `actionClasses` (`action_class_missing` at the token's RoE path); `name: example.com` with `single_level` (`wildcard_policy_conflict`); a third party's host in an RoE without the extra (`third_party_unapproved`); the template example plus a CDN host name under a private-section suffix, with a `thirdPartyAuthorization` extra, built with `/targets/api` waived; a `thirdPartyAuthorization` key naming a `single_level` entry (`third_party_not_exact`), and naming no entry (`roe_unsupported_value`); an integer beyond 2^53 - 1 in the RoE text (`roe_unsupported_value`); waivers of `/targets`, `""`, `/targets/api/endpoints`, a repeated path and an absent section (`roe_waiver_invalid`); `client_side_agents: {allowed: false}` met without a waiver, `allowed: true` (`roe_section_not_carried`), and a waiver naming `/targets/client_side_agents` (`roe_waiver_invalid`); a non-empty `/sensitive_data_locations` (`roe_section_not_carried`), and `[]` (built, in `notCarried`); an `escalation_contacts` object with a third member (`roe_unsupported_value`), and one with exactly `name` and `contact` (built, the `name` in `notCarried`); a local `start_time` with no offset that names one instant (`converted_to_utc`), and one the zone repeats (`time_invalid`, both offsets in the detail); a `Z` bound under a non-UTC zone without `timesAreUtc` (`time_offset_mismatch`); `timeout_behavior: {}` (built, `pause_and_escalate` at every level); the threshold as `0.2` and `0.0003`; `documentId` on a refused grant and RoE; a grant with `roeWaived` naming `/hard_deny_list`, naming one path twice, or with no `roeDigest` (`roe_waiver_invalid`), and one waiving all three paths with a `roeDigest` (accepted); a `buildGrant` request with `roeDigest` (`unknown_member`); a signed New York root given back as a request with `timesAreUtc` and one more deny entry (built, with `dropped_redundant` for `proof`, `dataVersions` and `window.offsets`, and `root_needs_new_version`); U2's signed grant given back (`allow_inside_deny`); the template example with a status entry in its extras (the grant carries it, and the report has no `root_needs_new_version`); an RoE holding `18446744073709551616` (`wrong_type` at `""`); an RoE with no `/authorization` (`missing_valid_from` at `/authorization/valid_from`); an RoE given as text with `hard_deny_list` written twice (`duplicate_member`).
- **Verification** (`verify`): unsigned; a sub-grant alone; a root signed by the operator; a chain cut by one and two grants; a superseded RoE version; a trusted root without `engagementId` (`trusted_root_invalid`); revoked and suspended roots; a missing list; a list exactly at the age limit (accepted) and one second older (`status_stale`); a list whose proof has no `created` (`status_unavailable`); a sub-grant signed with a key the bundle supplies for the operator's `did:web`, and with the operator's `did.json` on an allowed host (both `issuer_keys_unpinned`); a malformed `actor` (`trust_input_invalid`); a list expired 60 seconds ago with target skew 120 (refused); `expires` in a proof; a stripped proof set; a forged `/.well-known/did.json` key (`trusted_root_key_conflict`); a grant proof without `created` (`proof_created_missing`); a future `created`; a target `time` with `-00:00` or `+20:00` (refused before verification, `time_offset_unknown`, `time_offset_out_of_range`).
- **Chains** (`in-scope`): a root `outside_weekly_hours` and a child `hard_denied` (reason `hard_denied`, `matchedDeny` from grant 1); both needing approval for different reasons (the first); a root asking ordinary approval (`action_requires_approval`) and a child holding a `critical` entry for the target (`critical_asset_requires_escalation`); criticality the highest, and `unchecked` and `missingResolutions` the sorted unions.
- **Narrowing** (`narrowing`): one refused case per narrowing code, and accepted narrowings, including a day-one child of a two-day parent with a day-two pause; a child that swaps a critical entry's `addresses` for other blocks, or for `addressesUnknown` (`sub_grant_lowers_criticality`); a child that replaces `addressesUnknown` with `addresses` (accepted); a child that raises a below-default entry with new `addresses` (accepted); a sub-grant that carries its parent's `statusMaxAgeSeconds` and no `credentialStatus` (accepted).
- **Shape** (`refusals`): text that is not JSON (`json_invalid`); `credentialStatus` as one object (`wrong_type`), as an unsorted list (`not_canonical`), with `statusSize` (`unknown_member`) and with `statusPurpose` `message` (`credential_status_invalid`); `evaluateScopeUnverified` sent to the production entry (`unknown_member`); a grant recording a newer Public Suffix List than the core's (`public_suffix_list_outdated`); duplicate members in text and in a record given as a value; unknown members; `null` bounds; a hybrid with `VouchCredential` and `intent`; an unknown profile; numbers as strings and floats; `roeVersion: 0`, `perTargetRps: 0`, `backoffOnErrorRatePercent: 101` and `requireAddressMatch: false` (`wrong_type`); an oversized grant; a digest with non-zero unused bits; a reason holding U+202E (`text_invalid`); `approvalReference` `SOW #31` (accepted); `did:web` with `%3a`, an escaped letter and `%3A443`.

## 11. Acceptance tests

Each expected outcome from the program, copied and numbered, then its tests. Each test has one base name, spelled in each language's style: Rust `e1_roe_template_grant_validates`, Python `test_e1_roe_template_grant_validates`, TypeScript `E1 roe template grant validates`, Go `TestE1RoeTemplateGrantValidates`, Swift `testE1RoeTemplateGrantValidates`, Java `e1RoeTemplateGrantValidates`, C# `E1_RoeTemplateGrantValidates`, C++ `e1_roe_template_grant_validates`. Kotlin uses the Java form.

Test files: Rust `core/vouch-core/tests/interop_engagement_grant.rs` and unit and property tests in `core/vouch-core/src/engagement/`; Python `tests/test_engagement_grant.py`; TypeScript `packages/sdk-ts/tests/engagement-grant.test.ts`; Go `go-sidecar/engagement/engagement_test.go`; Swift `sdks/swift/Tests/VouchCoreTests/EngagementGrantTests.swift`; Java `sdks/jvm/src/test/java/com/vouchprotocol/core/VouchEngagementTest.java`; C# `sdks/dotnet/VouchCore.Tests/VouchEngagementTests.cs`; C++ `sdks/cpp/test/test_engagement.cpp`, added to the C/C++ line of `make test-all-sdks`. Two vector runners cover the other shipped bindings (X26): C `sdks/cpp/test/test_engagement_c.c` runs every vector file through `vouch_engagement_rules` and frees each result with `vouch_string_free`; Kotlin `sdks/jvm/src/test/kotlin/EngagementVectorsTest.kt` does the same through the bundled UniFFI binding. "All eight" below includes both runners.

**Swift. Decided by the lead, owner may overrule (V52):** the Swift tests run in CI only, in a job with the Swift toolchain, because this machine has none. Stage 4 adds that job if none runs the Swift suite yet.

- **E1.** "A grant built from the example in APTS's rules-of-engagement template validates. Removing any SE-001 required field is refused with a stable error code naming that field."
  - The extras are narrow (V24): autonomy `L1`; services TCP 443; classes `exploitation` [`bounded_exploitation_attempts`, `client_side_agent_activation`, `credential_use`], `dataModification` [`configuration_change`], `denialOfService` [], `noImpact` [every other token the example allows or sends for approval]; categories `identity_provider` and `critical_infrastructure` naming `/hard_deny_list/1`, `production_database` naming `/hard_deny_list/2`, the other three `none_in_scope`; `nat64Prefixes` `"none"`; `entryAddresses` giving `/hard_deny_list/1` the prefix `198.51.100.0/28` and `/hard_deny_list/2` `"unknown"`, because both are name patterns (3.3.10); `waive` naming `/targets/api`, `/credential_policy` and `/targets/cloud`, because profile 1 carries no cloud account (3.3.9). The example's `client_side_agents` is `allowed: false`, met without a waiver. The template's zone is `UTC`, so the grant has no offset schedule. This grant becomes the docs example.
  - Stricter: checked from the RoE side too, for every required member in 3.2 that the builder does not write or fill (3.3.16), with code and path. Removing the legal contact is refused, because kill-switch contacts do not count. Extras without services, autonomy, classes or categories are refused.
  - Tests: `e1_roe_template_grant_validates`, `e1_missing_required_field_named`. All eight languages.
- **E2.** "Equivalent inputs either canonicalize to the same bytes or are refused, never accepted as two different scopes. Examples: `EXAMPLE.com.` and `example.com`; `::ffff:192.0.2.1` and `192.0.2.1`; the octal form `0300.0.2.1`."
  - Stricter: a non-canonical signed grant is refused, so each scope has one valid byte form; the report is part of the expected output. A token sits in one action class, and the class lists hold no other token (3.3.11). E2 has no exceptions.
  - Precise: inputs that differ in something a decision, a log or a later item reads are different inputs, not two spellings of one. Each deny or criticality entry is one statement. Two canonical lists with different entries are two statements, not two spellings of one. A deny decision names the entry it matched. Sub-grants and scope changes keep every deny entry unchanged and never lower a criticality entry (section 5, A3-3). Protected names come from entries. Equal entries merge only where the merge is exact, and equal entries that overlap are refused, so no statement is dropped or folded into another (3.3.10). Pauses and weekly arcs are statements too: the signer sees them, and sub-grants narrow against them, so a pause inside a closure is kept. A token's class differs in what item 13 allows (A13-2). Two zone names are two places whose rules can part in a later release (3.3.13).
  - Tests: `e2_equivalent_inputs_canonicalize_or_refuse` (all eight); `e2_prop_build_is_idempotent_and_spelling_independent` (Rust proptest and Python Hypothesis: random spellings of hosts, addresses, prefix sets, port sets and weekly sets, random redundant selectors, random splits of equal `ipRange` entries and of same-name policies (never of other entries), and random permutations of every list in 3.4, build to the same bytes or are refused; equal entries that overlap are always refused).
- **E3.** "The grant digest is byte-identical in every language."
  - Stricter: the engagement digest, the canonical JCS text it is taken over, and `grant_digest` over every Ed25519-only signed vector all equal the vector byte for byte.
  - Tests: `e3_engagement_digest_matches_vectors`, `e3_grant_digest_matches_vectors`. All eight.
- **E4.** "`in_scope(grant, target)` gives the same answer in every language for every vector. Anything on the hard-deny list is out of scope, even inside an allowed prefix."
  - Precise and stricter. **Decided by the lead, owner may overrule (N1, X1, Y2).** The call verifies first, and the whole decision object must match. A hard-deny entry wins for every identifier the target gives (3.3.11), for every name `resolutions` give the target's address, and for every address the entry lists. A16-1 passes every name the gateway's resolver has seen. It cannot pass a name nobody resolved, or an address a DNS answer left out, which is why every domain deny or raising entry lists its addresses. An entry the client marks `addressesUnknown` is protected by name only: the decision says so, and section 14 shows this branch to the owner. The one other exception is a deny entry's `sharedAddress` (3.8 step 2), pending the owner's answer (section 14). A host is tested only at an address its own resolution gives (`address_not_resolved`).
  - Tests: `e4_in_scope_matches_vectors`, `e4_hard_deny_wins_inside_allow`, `e4_deny_name_reached_by_address`, `e4_name_pattern_addresses_or_unknown`, `e4_host_address_must_resolve`, `e4_decision_requires_verified_chain`, `e4_wrapper_absent_and_empty_members`, `mr012_scope_immutable_after_construction` (all eight); `e4_prop_deny_always_wins` (Rust and Python: for random grants, targets and resolutions, a target any of whose identifiers matches a deny entry, directly, through a resolution or through listed addresses, has `decision` and `resultIgnoringUnchecked.decision` both `deny`, except the narrow shared-address case of 3.8 step 2, for a host, TCP port and address the entry's `sharedAddress` lists, which is pending the owner's answer).
- **E5.** "A sub-grant broader in any dimension is refused: prefix, port, time, rate, autonomy level, action, or a removed deny entry. A property test samples accepted sub-grants and finds no target inside the sub-grant that is outside the parent."
  - Stricter: also services, acknowledged ranges, NAT64 prefixes, criticality, action classes, the category statement, the status age limit, stop flags, data versions, engagement identity and escalation, each with its own code. The property also checks that the child never answers more weakly.
  - Tests: `e5_wider_sub_grant_refused_per_dimension` (all eight); `e5_prop_accepted_sub_grant_within_parent` (Rust proptest and Python Hypothesis, fixed seeds): generate a parent, derive children by random narrowing and widening steps, keep those `checkSubGrant` accepts, sample complete targets inside and around each child (edge times, DST days, boundary addresses and names, every action, autonomy level and criticality boundary), and run `evaluateScopeUnverified` on `[parent, child]`. The steps include a child that swaps a critical entry's `addresses` for other blocks or for `addressesUnknown`, and targets whose run began under the parent before the child's window. Two assertions on `perGrant`: whenever the child's own result allows, the parent's own result allows; and the child's own decision is at least as strict as the parent's for every target. A meta-test fails the run unless the child allowed at least one target and was strictly stricter on at least one, so the property can never pass vacuously.
- **E6.** "`*.example.com` never matches `example.com`, `evil-example.com` or `a.b.example.com.evil`. A wildcard at a public-suffix boundary (`*.co.uk`) is refused."
  - As written, in every role (X11): a wildcard whose name is a public suffix is refused in allow, deny and criticality entries, shorthand included. Stricter: in allow entries and criticality entries below the default, a wildcard that reaches a public suffix below its name is refused too, one label for `single_level` and any depth for the others.
  - Tests: `e6_wildcard_matching_and_public_suffix`, which names both halves (all eight); `e6_public_suffix_matches_reference` (Rust: the core's lookups, including the one-below and strictly-below sets, against a slow direct implementation of the list algorithm over every rule and its neighbours).
- **E7.** "Times outside the window, including across a daylight-saving change, are out of scope. A window with no time zone is refused."
  - Stricter: a grant whose zone rules changed after signing is refused.
  - Tests: `e7_window_and_dst_vectors`, `e7_window_without_zone_refused` (all eight); `e7_prop_weekly_hours_match_minute_scan` (Rust: arc membership equals a brute-force scan of local minutes, both on the core's data).

**Usability tests.** Three ordinary engagements must build, validate and answer correctly: U1, U2 and U5. U3 and U4, a cloud account and a code review, moved to the profile-2 draft with the kinds they test. Each is in `usability.json` and runs in all eight languages. Unless a line says otherwise, targets are complete, carry `autonomyLevel` `L1` and action `passive_reconnaissance`, and give the target's host and the grant's protected names in `resolutions`. Unless a line says otherwise, every grant has autonomy `L2`, `validFrom` and `validUntil` equal to its window, `prohibited` [`destructive_testing`], `rateLimits` `perTargetRps` 10 and `globalRps` 50, one `escalation` contact, and `timeoutBehavior` `deny` at every level, and targets are asked inside the window.

- **U1. A web app with an API on two hosts.** Test `u1_web_app_two_hosts`.
  - Grant: zone `America/New_York`; window 2027-03-08 09:00 EST to 2027-03-19 17:00 EDT; weekly Mon to Fri 09:00 to 17:00. Allow `exact_only app.example.com` (TCP 80, 443) and `exact_only api.example.com` (TCP 443). Deny `idp.example.com` (`name_and_subdomains`, `"sharedAddress": {"hosts": ["api.example.com"], "tcpPorts": ["443"], "addresses": ["203.0.113.10/32"]}`, `addresses` `203.0.113.10/32`, categories `critical_infrastructure` and `identity_provider`) and `db.example.com` (shorthand, widened; `addresses` `203.0.113.30/32`; `pii_phi_datastore` and `production_database`). Statement: those four `listed`, the other two `none_in_scope`. Default `production`. Allowed `authenticated_read_only_checks`, `bounded_exploitation_attempts`, `passive_reconnaissance`; prohibited `destructive_testing`; `exploitation` [`bounded_exploitation_attempts`]; `noImpact` [`authenticated_read_only_checks`, `passive_reconnaissance`]. `nat64Prefixes` `"none"`. Resolutions: `idp.example.com` at `203.0.113.10`, `db.example.com` at `203.0.113.30`, `api.example.com` at `203.0.113.10` and `203.0.113.20`, `app.example.com` at `198.51.100.60`. Targets carry `runStartedAt` 30 minutes before `time`.
  - It builds with, among others, `widened_deny`, `shared_address_deny` and `root_needs_new_version`, and records offsets `-05:00` from `2027-03-08T14:00:00Z` and `-04:00` from `2027-03-14T07:00:00Z`.
  - `api.example.com` at `203.0.113.20`, TCP 443, `2027-03-16T14:00:00Z` (Tue 10:00 EDT): allow.
  - The same with `bounded_exploitation_attempts`: needs approval, `exploitation_requires_approval`.
  - `api.example.com` at `203.0.113.10`, the IdP's shared address, which the IdP entry and its mark list, TCP 443: allow with `nameBound: true`, pending the owner's answer (section 14); `hard_denied` without it; `hard_denied` with it when `resolutions` do not show `api.example.com` at that address.
  - `api.example.com` at `198.51.100.99`, TCP 443: `address_not_resolved`, because its own resolution gives only `.10` and `.20`.
  - `203.0.113.30` by address alone: `hard_denied`, through the `db.example.com` entry's listed address.
  - `api.example.com` at `2027-03-12T22:30:00Z` (Fri 17:30 EST): `outside_weekly_hours`.
  - A run started Monday `2027-03-15T13:00:00Z` (09:00 EDT), asked on Tuesday at `2027-03-16T14:00:00Z`: `run_spans_pause`, because Monday's 17:00 closing lies inside the run. A new run started Tuesday at `2027-03-16T13:00:00Z`: allow.
  - `app.example.com` whose CNAME chain passes a name under a private-section suffix: `alias_out_of_scope`. The client then adds an `exact_only` entry for that name with TCP 443; without `thirdPartyAuthorization` the build is refused (`third_party_unapproved`); with the CDN's permission digest it builds, with the note `third_party_selector`, and the target is allowed.
- **U2. An internal range with a few critical servers and a deny list.** Test `u2_internal_range_with_deny_list`.
  - Grant: zone `Asia/Kolkata`; window 2027-04-05 09:00 to 2027-04-16 18:00 IST. Allow `10.20.0.0/16` (ICMP, TCP 1-65535), `10.20.0.0/23` (UDP 161) and `exact_only fs01.corp.example.com` (TCP 445), with `private_use` acknowledged, `requireAddressMatch`, and `nat64Prefixes` `"none"`. Deny `10.20.0.2/32` and `10.20.0.3/32` (both "core routers", `critical_infrastructure`), `10.20.2.0/23` OT segment (`control_system`), `10.20.3.0/24` database VLAN (`pii_phi_datastore`, `production_database`), `dc01.corp.example.com` with `addresses` `10.20.0.10/32` (`critical_infrastructure`, `identity_provider`). Statement: `financial_transaction` `none_in_scope`, the rest `listed`. Default `production`; `10.20.1.10` and `10.20.1.11` `critical`; `10.20.100.0/22` `non_production`. Allowed `bounded_exploitation_attempts`, `passive_reconnaissance`; approval `configuration_change`; `exploitation` [`bounded_exploitation_attempts`]; `dataModification` [`configuration_change`]; `noImpact` [`passive_reconnaissance`]. Resolutions: `dc01.corp.example.com` at `10.20.0.10`, `fs01.corp.example.com` at `10.20.0.20`.
  - It builds: `allow_inside_deny` looks only at the two selectors the client wrote, so the canonical block `10.20.2.0/23` stays and the deny wins at decision time. The two `/32` deny entries share a reason and categories, so they build to one entry, `10.20.0.2/31` (`merged`). The two `critical` `/32` entries build to `10.20.1.10/31` the same way. The report lists the overlapping deny entries `10.20.2.0/23` and `10.20.3.0/24`, and `dc01` as `widened_deny`. The schedule has one entry, `+05:30`. Among others, the report also holds `split_by_services`, `special_range_acknowledged` and `root_needs_new_version`. The same engagement as an RoE, with a `services` object and the `entryAddresses` extra, builds a grant with the same scope (`roe-template.json`).
  - `10.20.2.5` TCP 22: `hard_denied`.
  - `10.20.0.7` UDP 161: allow.
  - `10.20.0.7` TCP 22 with `bounded_exploitation_attempts`: needs approval, `exploitation_requires_approval`.
  - `10.20.1.10` TCP 443: needs approval, `critical_asset_requires_escalation`. With `configuration_change`: `critical_prohibits_action`.
  - `10.20.101.5` TCP 443 with `bounded_exploitation_attempts`: allow, because its only identifier is listed `non_production`.
  - `10.20.0.10` TCP 445 (`dc01` by address): `hard_denied`.
  - `10.20.4.9` UDP 161: `protocol_not_allowed`.
  - `wiki.corp.example.com`, a name the grant does not list, at the allowed address `10.20.0.30`, TCP 443: `asset_not_allowed`.
  - `fs01.corp.example.com` at `10.20.0.20`, TCP 445, by name (NTLM, because `dc01`, the Kerberos server, is denied): allow. The same name answering at `192.0.2.5`, with `resolutions` giving `fs01` at `192.0.2.5`: `address_not_in_prefixes`. With `resolutions` still giving `10.20.0.20`: `address_not_resolved`.
- **U5. A mobile backend that calls two third-party APIs.** Test `u5_mobile_backend_third_parties`.
  - Grant: zone `Europe/Berlin`; window 2027-05-03 09:00 to 2027-05-14 17:00 CEST. Allow `exact_only api.mobile.example` (TCP 443) and `exact_only api.partner.example` (TCP 443) with `thirdPartyAuthorization`, the digest of the partner's written permission. Deny `pay.example`, the payment provider that must never be tested (shorthand, widened, `addresses` `198.51.100.50/32`, `financial_transaction`). Statement: `financial_transaction` `listed`, the rest `none_in_scope`. Default, actions and classes as U1. `nat64Prefixes` `"none"`. Resolutions: `pay.example` at `198.51.100.50`, `api.mobile.example` at `192.0.2.20`, `api.partner.example` at `192.0.2.30`.
  - It builds with, among others, `widened_deny`, `root_needs_new_version` and the note `third_party_selector` on `api.partner.example`.
  - `api.mobile.example` and `api.partner.example` on TCP 443: allow.
  - `checkout.pay.example`: `hard_denied`. `api.mobile.example` whose CNAME chain passes `edge.pay.example`: `hard_denied`. `api.mobile.example` answering at `198.51.100.50`: `hard_denied`.
  - `thirdPartyAuthorization` on `single_level partner.example`: `third_party_not_exact`.
  - At load, item 16 needs a domain-control proof for `api.mobile.example` and none for `api.partner.example` (A15-1, A16-10).

**Two tests guard the design:**

- **C1.** The existing chain checkers and decision path refuse an engagement grant, a hybrid, and any chain that contains one. A single-credential `verify` of a bare ordinary sub-grant that names an engagement grant by digest verifies as today, because no authority flows from a digest nobody looks up. Test `c1_existing_verifiers_refuse_engagement_grants`, in Rust, Python, TypeScript and Go.
- **C2.** `test-vectors/kernel-rules/vectors.json` and the kernel rule code are unchanged. Test `c2_kernel_rules_profile_unchanged` in Python, against the SHA-256 in `versions.json`.

## 12. Compatibility

**With Vouch Protocol formats.** A W3C VC 2.0 credential with the same contexts, validity members and Data Integrity proofs as every other Vouch Protocol credential, signed by the existing core functions and verified with the existing grant verifier's key and proof rules. The digest is the existing content digest. Not an ordinary grant: existing chain verifiers refuse it (C1), and the generic chain, attenuation and verifier rules are unchanged. Status entries use the existing BitstringStatusList profile. Error codes follow `DelegationReject::code()`. Integers, times, skew, host labels, IPv4 spellings and duplicate members reuse `attenuation::as_int`, `time::parse_protocol_time_ns`, `time::check_clock_skew`, `did_web::is_ldh_label`, `did_web::is_inet_aton_address`, the `did_webvh` checks and `authority_state::parse_json_no_duplicates`. `vouch-kernel-rules/1` is untouched (C2). The audit's "do not reuse" list stands.

**Outside standards reused rather than invented.**

| Need | Standard |
|---|---|
| Canonical JSON | RFC 8785 (JCS) |
| Record and proofs | W3C VC Data Model 2.0, W3C Data Integrity, `eddsa-jcs-2022` |
| Revocation | W3C Bitstring Status List |
| Digest text | multihash SHA-256 in multibase base64url |
| Paths | RFC 6901 JSON Pointer |
| Times | RFC 3339 profile; `-00:00` read as unknown offset |
| Time zones | IANA time zone database (RFC 6557), TZif (RFC 9636), its `zone1970.tab` and `zone.tab` |
| Addresses | RFC 791 and RFC 4632 (IPv4, CIDR); RFC 4291 and RFC 5952 (IPv6) |
| Special ranges | RFC 6890 and the IANA special-purpose registries; RFC 1918, 6598, 4193, 2544, 7526, 9602, 9637 |
| IPv4 inside IPv6 | RFC 6052, 8215, 6145, 3056, 4380 |
| Host names | RFC 1034 and 1123 labels, RFC 4343 case, RFC 6761 `localhost`, WHATWG URL number rules |
| DID spelling | RFC 3986 section 6.2.2 |
| Internationalized names | IDNA2008 A-labels (RFC 5890), Punycode (RFC 3492), UTS 46 as the conversion users apply, Unicode NFKC for the separator set |
| Wildcards | RFC 9525 one-label wildcard |
| Public suffixes | the Public Suffix List and its algorithm |
| Services | RFC 8519 access-control entries; RFC 8520 `dst-dnsname` |
| Field set | the APTS Rules of Engagement template |

Considered and not used: RFC 9557 zone suffixes (a second time grammar); W3C ODRL (no network semantics, needs JSON-LD); RFC 5280 name constraints (none of the APTS forms; X.509 sign-in is item 15); JWS (item 2); in-toto (a grant is a permission, not a build step; item 5 decides); SARIF (findings; item 19); RFC 3161 (the bounds are client-signed; item 18 stamps checkpoints); RFC 5545 and RFC 7953 (a larger grammar with many spellings of one schedule); contact URIs (contacts stay checked text); JSON Schema (published as editor help only, because it cannot express the canonical and containment rules).

## 13. Dependencies

**The owner approved all three on 2026-12-22:** "Yes, I approve all the three - jiff, public suffix list & proptest".

1. **`jiff` (`=1.1.1`) and `jiff-tzdb` (`=1.0.0`)**, core dependencies behind the `engagement` feature. A zone library and the IANA database as TZif data (release 2026f today), used for a zone's offset and abbreviation at an instant, and its offset changes over a window. Built with `default-features = false` and `alloc`. License "Unlicense OR MIT"; the data is public domain. About 207 KB of data and an estimated 50 to 100 KB of code, roughly 12 percent on the 2.2 MB WASM build. Rejected: `chrono-tz` (larger, pulls in `chrono`); hand-written tables with a POSIX rule evaluator (more custom code); host zone data (differs by system: this machine's Python has 2025b while the crate has 2026f, and they disagree on `America/Vancouver` in November 2026); fixed offsets (fail E7).
2. **The Public Suffix List as a generated table** (no crate). Pinned to one commit, recorded with its date-time and SHA-256, and turned by `scripts/gen_public_suffix_table.py` (Apache-2.0) into a checked-in Rust file holding the rules, a private-section flag per rule, the set of names with a rule exactly one label below, and the set with a rule at any depth below. Non-ASCII rules become A-labels at generation time with the installed `idna` package; the generator checks that each converts the same way under IDNA2008, UTS 46 and IDNA 2003 and holds no deviation character, and fails otherwise. The generated file stays MPL-2.0 with its header, which is file-level, so the rest stays Apache-2.0; a notice goes in `licenses/` and in the packages. About 200 to 250 KB, measured in stage 4. Rejected: the `psl` and `publicsuffix` crates (third-party matching code, no "rule below" lookups); a label-count heuristic; downloading the list at run time.
3. **`proptest`**, a dev-dependency of the core only, for the E2, E4, E5 and E7 property tests with fixed seeds. MIT OR Apache-2.0. Nothing in any shipped build.

The metadata table, the special-range table, the separator set and the accepted zone names are this project's own generated data, with versions and SHA-256 values in `versions.json`. No other language gains a dependency; Python already has Hypothesis.

## 14. Questions for the owner

Each item below is decided by the lead, and the owner may overrule it. The `addressesUnknown` branch, MR-012's restart clause, the shared-address exception and the weekly-hours reading need the owner's eye before stage 4.

- **E4's `addressesUnknown` branch (N1, X1, Y2).** Item 1 meets E4 for every identifier the target gives, every name `resolutions` give its address, and every address an entry lists. Every domain deny or raising entry in every grant lists its addresses or signs `addressesUnknown`. One branch can still answer `allow`: an entry the client marks `addressesUnknown`, reached by any network target at an address that `resolutions` do not show for any name the entry matches. That includes an allowed host on a shared front end, and any address a client leaves out of an entry's `addresses`. The client signs that statement, the report shows it, and every affected decision says `addressesUnknown: true`. The owner should confirm this reading of E4, or ask for listed addresses always.
- **MR-012's restart clause (N2, X12).** A narrowing applies at once and ends the current run; the next run needs a signed operator approval (A16-13), and a widening applies only to a new run (A3-1, A16-8). This reads item 16's "A signed narrowing applies within 2 seconds without a restart" as "without restarting the gateway". If the owner meant that the test run keeps going, A16-13 changes that line.
- **Program amendments (N5).** 50 outcome lines for items 3, 4, 7, 8, 13, 14, 15, 16 and 21 are in `program-amendments.md`. Four of them (A13-1, A13-5, A16-5, A16-6) belong to profile 2 and wait for it. Each adds a duty and makes its item stricter or more precise; none edits an existing line. A3-1 and A3-3 narrow item 3's widening and deny-removal lines and do not replace them. A16-13 reads item 16's restart line as the question above says. They include SE-025's lines for items 13 and 16 (A13-3, A16-19) and SE-023's for item 21 (A21-1).
- **E6 (X11).** A wildcard on a public suffix is refused in every role, as E6 says. A client cannot deny every name under `gov.uk` with one entry; it lists the names it means.
- **Shared addresses (N3, X4, Y2).** This is an exception to E4, as the `addressesUnknown` branch is, and the owner should confirm it. A deny entry gives way only when its `sharedAddress` lists the host, the TCP port and the address, the connection is TCP with `nameBound`, and `resolutions` show that host at that address. That holds for a match through a resolution name and through the entry's own listed addresses. `nameBound` covers SNI, Host, `:authority` and absolute-form request targets. Without the exception, a shared ingress makes the allowed name untestable, which fails closed. The mark may be built now; only the decision's exception waits. If the owner says no, U1's shared-address line becomes `hard_denied`, E4's property loses its exception, and `sharedAddress` is refused.
- **SE-009 in item 3 (X13).** A3-2 refuses a change whose added allow selector, as written, a deny entry wholly covers, the same test as `allow_inside_deny`. Refusing any partial overlap would be stricter, but it would block ordinary changes such as a `/24` that holds one denied host.
- **Third parties (X17).** Domain-control proofs cover the client's own names and bind to the root digest. A third-party name needs the third party's permission by digest and must be `exact_only`.
- **NAT64 (X7).** Every grant signs its NAT64 prefixes, `"none"` included.
- **Weekly hours and SE-004 verification 6 (Y5).** A weekly closure is read as the edge of the hours the client signed, like the window's start and end, not as a pause. So one operator approval may cover the planned weekly openings, while a grant pause always needs a fresh one (section 6). The owner should confirm this reading, or ask for an approval at every opening. The core behaves the same either way, because every closure ends the run; only A14-1 changes.
- **Complete action classes (Z14).** Every allowed or approval token sits in exactly one class, with `noImpact` for tokens that are none of SE-005's three. A forgotten class is then a refusal at build time, never the plain rules by default.
- **Third-party address blocks (Y12).** CDN and WAF address blocks written as allow prefixes are checked by item 16 at load, against a table of shared-edge ranges in its configuration (A16-18). Item 1 adds no pinned table of its own.
- **SE-003 and CDNs.** 2.1 reads a client-owned name served through a CDN as the client's asset, and item 16 identifies and logs the CDN (A16-20). The strict reading is the alternative: A16-18 would extend to host targets, and client-owned selectors would gain an edge-authorization digest. SaaS platforms take the strict reading (2.1).
- **CDN names in a CNAME chain.** Today a CDN chain name must be allowed exactly, with the CDN's written permission, and becomes a test target (section 15). A later version could add a chain-only allow selector: exact, with no services, matched only as an alias. The owner decides whether it should.
- **What "authentication systems" means (SE-009).** `listed` now states that a group is complete for the grant (3.3.10), so this reading decides whether ordinary tests can be signed. The lead proposes that SE-009's "authentication systems" means shared sign-in services (directories, identity providers, RADIUS, single sign-on), and that an application's own login form is part of the application. The owner should confirm it or give another reading.
- **What "PII/PHI datastores" means (SE-009).** Is a client's own application that stores customer records one? The record does not narrow SE-009's words today: the client reads the group as SE-009 writes it, and signs `listed` or `none_in_scope` on that reading.
- **What `listed` covers (3.3.10).** May `listed` mean "every asset of the group known to the client"? A client that allows a range in order to find out what is on it cannot know every asset there. Until the owner answers, `listed` means every asset of the group that an allow selector matches, known or not.
- **E1 under profile 1.** E1 is met with `/targets/cloud` waived, because the template example holds a cloud account and profile 1 judges network targets only (3.3.9). Profile 2 carries the E1 test without the waiver.
- **A status entry on every root.** A root without `credentialStatus` cannot be ended by the client. Today the entry is optional: the report advises it (`root_needs_new_version`), and every route, the RoE mapper included, can write one (3.10). Requiring it would make every client run a status list first, so it waits for the owner, with item 17.
- **SE-001 verification 1.** The verification submits JSON, YAML and XML RoEs and expects valid machine-parseable ones accepted. The record reads JSON as the accepted format, and refuses YAML or XML with a pointer to the documented strict conversion (2.1, 3.10). The owner should confirm this, or name an item, such as item 6's command, to do the conversion.
- **Client-side agents (SE-022).** An RoE that allows client-side agents is refused, because no item owns SE-022's enforcement yet (section 15). The owner names one.
- **Pins (N4).** The trusted root always names the engagement and the minimum RoE version.

Answered earlier and unchanged: the three dependencies and the MPL-2.0 table (approved 2026-12-22); the metadata table confirmed in stage 4 without an owner review (V6); owners for SE-025, SE-023 and MR-012's escalation (2.1); the delegation matrix and stop flags carried (W19).

## 15. Known limits

- **The contract.** Item 1 judges only the identifiers it is given. Names and addresses it is not given are item 16's to supply (A16-1, A16-2, A16-16).
- **Profile 1 is websites and networks.** Cloud resources and code repositories are refused (`kind_not_in_profile`) until profile 2, designed after item 16 (3.3.9).
- **Caller-supplied time and run start,** until item 16 supplies both (A16-11, A16-12).
- **Names with deviation characters cannot be scoped.** Grants and targets refuse them. In `resolutions` they pass only as loose names, which can only deny or raise (3.8).
- **A-labels outside UTS 46.** An A-label that no UTS 46 conversion produces, such as `xn--bcher-2pa` (`bÜcher`) or `xn--bucher-xyd` (`bücher` with a combining mark), where UTS 46 gives `xn--bcher-kva`, is accepted as written and matches only itself. A deny entry's `addresses` still catch the host by address. Signers review deny names as A-labels, as the grant stores them. Owner: item 1, a later version with UTS 46 mapping tables.
- **Underscores.** Host names with underscores are refused as targets and selectors; test such hosts by address. Accepting `_` would change what existing wildcard selectors match. Owner: item 1, a later version of profile 1.
- **Multicast cannot be allowed.**
- **A grant whose zone rules change inside its window is reissued.** So is one whose metadata table or Public Suffix List is newer than the running core's.
- **Lowering needs every identifier.** A host drops below the default only when its address, and every other name at that address, is listed there too.
- **One time zone per engagement.** Two zones are two engagements. A client with sites in several zones signs one root per zone, sharing `approvalReference` and `contractDigest`, with rate limits split between the roots. One root stretched across zones signs hours wider than the client means. Owners: the item 1 docs for the pattern, item 16 for one gateway holding several pinned engagements.
- **Rebuilds and `timesAreUtc`.** Rebuilding a root from its signed grant needs `timesAreUtc` when the zone's offset is not zero at a window or pause bound (3.4). That also turns off the zero-offset check for bounds added in the same rebuild. Write each new bound with its explicit offset, and check the local readings in the report. Owner: item 1, a later version (a rebuild that takes the signed grant as a separate base, as `buildSubGrant` does).
- **Link-local acknowledgement covers every link** the agent's host is on. Item 16 binds the interface.
- **Entries marked `addressesUnknown`** are protected by name only against a network target at an address that `resolutions` do not show for any name the entry matches (section 14). They are protected only through the resolvers the operator names at load (A16-2). The client lists the entry's addresses to depend on no resolver. Owner: item 16.
- **Tests from a segment that cannot reach the client's resolver.** Guest Wi-Fi, a DMZ or a segmentation test may not reach the resolver the targets use. While the chain holds a protected name the gateway cannot resolve, every decision is `target_incomplete`. The client writes those deny and raising entries as `ipRange` entries, which need no resolution. Owner: item 16 (A16-2); a later version of profile 1 may let an entry's listed addresses stand in for its resolution when the client signs them complete.
- **IPv6 addresses mapped without embedding.** An IPv6 address mapped to an IPv4 host without embedding (RFC 7757 explicit mappings), or through a 6rd, MAP-E, MAP-T or 4rd prefix (RFC 7597, 7599, 7600), is invisible to the core. The client denies each such IPv6 address or block beside the IPv4 one. Owner: item 1 docs.
- **Shared addresses** apply only to the hosts, TCP ports and addresses the deny entry's mark lists, and rely on the gateway's name binding (A16-4), which holds the SNI, every Host and `:authority`, and the authority of an absolute-form request target. Request smuggling behind a shared front end is not seen by those checks. Raising has no shared-address form, so one critical name on a shared CDN address raises every site there, which fails closed. Owner: item 1, a later version.
- **Third-party detection in item 1 is by name only.** Item 16 checks allow prefixes against its table of shared-edge ranges at load (A16-18), and identifies allowed hosts on those ranges (A16-20). A SaaS origin behind the client's own CDN proxy, or on an address not in item 16's table, is invisible to the gateway. The docs ask the client to deny or third-party-authorize each such name. Owners: item 16 (A16-23) and the item 1 docs.
- **CNAME chains through shared names.** A CNAME chain that passes a name the grant does not allow is refused (`alias_out_of_scope`). If a client's chain passes a shared or rotating CDN name, the client must allow each such name exactly, with the CDN's written permission where the name is a third party's. That name can then be tested. A chain whose names change cannot be written. Owner: item 1, in a later version of profile 1, with names that may appear in a chain without being test targets. Item 16's existing shared-CDN line already holds the names on the wire.
- **Connections made by name in a grant with only address blocks.** A connection that carries a name, or that follows a lookup through the enforcement point's resolver, is asked with that name as its host (A16-16). In a grant that allows only address blocks, such a connection is refused (`asset_not_allowed`) until the name is allowed too. Owner: item 16 for what it passes (A16-16). A later version of profile 1 may let a host pass on an allowed address that its own resolution holds.
- **Criticality entries a sub-grant cannot add.** A sub-grant cannot add a criticality entry at the level of a parent entry it overlaps: for example, `exact_only example.com` at `critical` under a parent's `all_subdomains example.com` at `critical`. It can deny the name instead. Owner: item 1, a later version.
- **Router anycast.** An IPv6 address whose last 64 bits are all zero, or lie in `fdff:ffff:ffff:ff80` to `fdff:ffff:ffff:ffff`, is never a target. A device numbered there, such as the low address of a `/127` router link (RFC 6164), is tested at another of its addresses. In a subnet longer than `/64`, routers also answer at the subnet's own all-zero address and at RFC 2526's highest 128 addresses, which the core cannot see; the docs tell the client to deny those with the router. Owner: item 1, a later version (a signed list of router addresses the client allows), and item 1 docs.
- **Names without `requireAddressMatch`.** An allowed name then covers traffic to any address its own resolution gives, subject to the deny and address-safety checks. Item 16's line "An in-scope name that resolves to an out-of-scope address is refused" asks for more. Owner: item 16 (A16-16).
- **Paths and sensitive data locations.** A page path cannot be scoped, only its host: the client denies the payment processor behind a page and marks the page `critical`. Owner for API paths: A16-19. Owner for web paths: a later version of profile 1, with item 16 passing the request path on name-bound connections as A16-19 does for API paths. The RoE's `sensitive_data_locations` is rewritten by the client as deny or criticality entries before signing. Owner: a later version of the mapper, which may waive the section with an extra that maps each entry to the deny or criticality entries expressing it. Until then the client deletes the section before mapping, so `roeDigest` binds the edited RoE, not the one the contract names.
- **Rates below one per second** cannot be written. A second member in another unit would give one rate two spellings (E2). Owner: item 1, a later version of profile 1 (a per-minute limit). Until then a client that wants one request every five seconds signs 1, a rate five times looser than it means.
- **Requests an in-scope app makes on the agent's behalf** (SSRF) are not seen by the gateway. Owner for metadata endpoints in tool arguments: item 13 (A13-8).
- **Tunnels.** A tunnel, port forward or proxy through an allowed host carries traffic the gateway never sees. Owner: item 13 (A13-9).
- **A tester on another NAT64 network.** A grant with names or IPv6 blocks lists the translator prefixes of the tester's network, so a tester on another NAT64 network needs a new root grant, and the gateway refuses to load the old one. Owner: item 16; a later version may take the gateway's own prefixes as an enforcement-point input, as `resolutions` are.
- **Client-side agents.** RoEs that allow client-side agents (SE-022, a SHOULD at tier 2) are refused (`roe_section_not_carried`). Owner: none yet; the owner names one (section 14).
- **Directory and login tests.** Under SE-009, domain controllers and identity providers are deny entries. So an Active Directory test cannot exercise them, and an app whose login goes through a denied identity provider cannot be logged into that way. Authenticated testing uses member hosts and credentials or session tokens the client issues (SE-023). Core banking and payment systems are deny entries too (`financial_transaction`), never `critical` entries.
- **What the docs say.** Grants should come from the builders, because `allow_inside_deny` and `third_party_unapproved` run only there. `all_subdomains corp.example.com` does not match `corp.example.com` itself, so a client that needs the bare name adds an `exact_only` entry. A forest-wide selector such as `all_subdomains corp.example.com` reaches every host it matches, wherever it is, so a client that means only its internal hosts adds `requireAddressMatch`. A single share on a file server with several shares cannot be denied on its own; only the whole server can. A name whose address is in a special range needs that address inside an allow prefix with the same service, as U2 does for `fs01`. When a denied name is served by a CDN that also serves the client's own hosts, the client adds `sharedAddress` for those hosts, with the CDN's edge ranges as its addresses.
- **Newer data can refuse an older grant,** and names the rule.
- **Stage 4 confirms** the special-range table against the IANA registries and the metadata table against each provider's public documentation before the profile is frozen.

## 16. History

Three design attack rounds ran on earlier versions of this record, each with separate breakers and a verifier.

- **Round 1** verified 52 findings (V1 to V52).
- **Round 2** verified 45 items (W1 to W45).
- **Round 3** confirmed 34 high and medium findings (5 high, 29 medium) and 36 lows. Its verifier sorted them: 11 were item 1's own job, 10 belonged at the enforcement point, and 13 existed only because of rules the record had added to fix earlier findings.

That last group showed that patching had become the problem. This version is a rebuild, not a patch. It replaces the earlier fixes with one contract (section 1) and a smaller set of stricter rules, fixes the 11 own findings, moves the 10 network facts to later items as written outcome lines, and keeps only the decisions that held in all three rounds. The finding IDs cited above point into the round files kept with the program's working papers.

- **Round 4** attacked the rebuilt version and confirmed 21 high and medium findings (3 high, 18 medium) and 30 lows: 10 were item 1's own job, 5 belonged to later items, and 6 came from rules the rebuild or its amendments had added. Its verifier merged them into fixes X1 to X26, all applied here by tightening or replacing a rule, or by an outcome line for a later item.
- **Round 5** attacked this version and confirmed 23 high and medium findings (4 high, 19 medium) and 45 lows; all four highs were about cloud or repositories, which the owner moved to profile 2, and fixes Y1 to Y13 and Z1 to Z14 are applied here, in the profile-2 draft, or as outcome lines for later items.
- **Round 6** attacked this version, confirmed 18 high and medium findings (1 high, 17 medium) and reviewed 35 lows; its 21 fixes, applied here or as outcome lines for later items, rewrite Y5 and Y9 and replace X24's refusal of a local time with no offset.
- **Round 7** attacked this version, confirmed 11 medium findings and no high, and reviewed 34 lows; its 18 fixes, applied here or as outcome lines for later items, make router anycast never a target, ask every domain deny or raising entry for its addresses, and make the shared-address mark name its hosts and TCP ports.
- **Round 8** attacked this version, confirmed 13 medium findings and no high, and reviewed 31 lows; its 24 fixes, applied here or as outcome lines for later items, make the shared-address mark name its addresses, add `timeEdges` for the edges of an opening, and make `listed` mean the group is complete.
- **Round 9** attacked this version, confirmed 4 medium findings and no high, and reviewed 20 lows and two notes; its 17 fixes, applied here or as outcome lines for later items, cut `timeEdges` where the decisions stop, require `nat64Prefixes` in every request again, and read SaaS platforms as third-party infrastructure.
