# ADR 001, profile 2: cloud resources and code repositories (draft)

- Item: 1 of the engagement-records program, profile 2.
- Stage: draft. **Not yet attacked.** No design attack round has looked at this text. It is designed after item 16, the gateway, exists, and only then attacked.
- Date: 2026-12-22.
- Profile 1: `001-engagement-grant.md`, websites and networks. Profile 1 refuses everything this draft describes, with `kind_not_in_profile` (its section 3.3.9).
- Bracketed IDs such as X3 or R5 point to the lead decisions and the history of the profile-1 record. Section numbers in "3.3.9" form point to the profile-1 record unless this draft says otherwise.

## Why a second profile

The owner split item 1 in two on 2026-12-22.

Profile 1 judges network targets: names and addresses. Those rules are settled enough to build.

Cloud resources and code repositories are different. Whether a cloud call or a git fetch stays in scope depends on what the gateway can see on the wire: which account owns a resource, which path a fetch asks for, which name a connection carries. That gateway is item 16, and it does not exist yet.

So profile 2 waits for it. Until then, profile 1 refuses every cloud and repository selector, target and RoE section. A case profile 1 cannot express yet is a refusal, never a quiet "yes".

This draft starts from the text profile 1 moved out, below. The list in the next section is what profile 2 must settle before it is attacked.

## What profile 2 must settle

Each line is a rule the profile-2 design adds or a choice it makes.

1. **Its own profile name.** Profile 2 names its own `engagementProfile`, so a profile-1 core refuses its grants (`profile_unsupported`).
2. **The RoE's cloud section.** Profile 2 carries the RoE's `/targets/cloud` section. It meets SE-001's cloud resource identifiers, in the target list and in verification 4. Profile 1 can only waive that section.
3. **Repository fetches.**
   - A fetch passes only when the gateway's own resolver shows the repository host at the fetch address. When the host's resolution is missing, the decision is unchecked.
   - A grant that allows only repositories carries the address rule and `nat64Prefixes` too.
   - Item 16 asks about a fetch only on a connection whose SNI and Host name the repository host.
   - Vectors: U4 with a fetch to `198.51.100.99` is denied, and a fetch through the client's own NAT64 prefix is refused.
4. **Containers above a cloud deny.**
   - A cloud deny or raising entry also matches a target resource that holds it: the bucket above a denied prefix, the resource group above a denied database.
   - The builders refuse an allow on such a container.
   - Vectors: a lifecycle rule on the bucket, a resource-group delete, and the same two under a critical entry.
5. **Calls that create resources.** A cloud target says when the call creates resources. Such a call matches only a `cloudAccount` allow for that account and region. Item 13 sets the flag.
6. **One byte form for resource allows.**
   - Allow `cloudResource` selectors merge by provider, account and id, with the union of their regions.
   - They drop regions that a larger selector already allows. The validator refuses the unreduced form.
   - Both cloud containment rows in section 5 say "the child's regions are a subset of the parent's".
7. **Inventory.** Ordinary cloud reviews start with an inventory. Profile 2 picks one way and signs the client's choice in the grant:
   - control-plane list and describe calls, which read no data and change nothing, pass resource deny entries and are still logged;
   - or a resource deny's reach over bulk calls is limited by account and region.
8. **Identifier forms.**
   - Each provider's account and resource forms become pinned protocol data, one table per provider.
   - The builders and the validator refuse any other form, and adapters send exactly the table's form.
   - An RoE that gives a resource name as a string is pointed to `targetSelectors`.
   - E1's template account `prod-account-1` gets an explicit answer.
   - Profile 2 carries the E1 test without the `/targets/cloud` waiver that profile 1 needs.
9. **What a call touches.**
   - A call touches the source of any snapshot, backup, replica or clone it reads, copies, exposes or changes. The adapter looks that source up.
   - U3 uses real-shaped identifiers, and a test shows a snapshot share of a denied database refused.
10. **Network addresses of cloud entries.** Cloud deny and raising entries list their network addresses, or sign `addressesUnknown`, whenever the grant can reach addresses through any network allow.
11. **Regions on the deny side.** A `cloudResource.regions` member on a deny entry is dropped and reported, as `account` is.
12. **The `global` region.** The report notes a `cloudAccount` allow that lacks `global`.
13. **Allow-only entries from an RoE.** The mapper gains a way to write allow-only cloud resources and repositories, which the template can only write as strings.
14. **Git over SSH.**
   - Profile 2 says whether git over SSH is passed through or refused at a forge that holds a denied repository (the forge line, A16-5, below).
   - If it is refused, U4 drops TCP 22.
15. **U4's action.** U4's targets carry `source_code_review`, the only action its grant allows.

## What carries over from profile 1

Profile 2 is built on top of profile 1, so profile 1's rules after its fifth round apply here too. Some of them change the moved text below, and the draft is updated when it is next worked on:

- Deny and criticality entries equal in reason, categories, level and flags merge into one entry (profile 1, 3.3.10). That covers cloud and repository entries too.
- Every token in `actions.allowed` and `actions.requireHumanApproval` sits in exactly one of four action classes, with `noImpact` for tokens that are none of SE-005's three (profile 1, 3.3.11). U3's classes gain `noImpact` [`passive_reconnaissance`]. U4's become `noImpact` [`source_code_review`], because a token in no class is refused.
- Every grant signs `nat64Prefixes`, and every name pattern in a deny or raising entry lists its addresses or signs `addressesUnknown`, whatever the grant allows (profile 1, 3.3.3 and 3.3.10). U4 gains `nat64Prefixes`.
- A host is tested only at an address its own resolution gives (profile 1, 3.8). Line 3 above carries this rule to fetches.
- Target `time` is read before any other member, and a malformed one is a refusal (profile 1, 3.8).
- With more than one target kind, the parse codes `target_missing_kind` (no kind) and `target_kind_ambiguous` (more than one) return.

## The text moved out of profile 1

This is the text as it stood in profile 1 before the split. It has not been changed except to remove the parts that stayed in profile 1.

### Lead decisions

| ID | Decision | Where |
|---|---|---|
| R5 | The `case` marker is removed (V28). Case follows the entry's role. | Selectors and case |
| R7 | `unchecked: resource` is removed (W11). A cloud target lists every resource it touches, or says it acts on resources it does not name (X2). | Selectors and case |
| X3 | A repository fetch is a repository target with its own address and port, so a forge host is never opened to network testing. | Selectors and case |
| N1, X1 (cloud half) | Every cloud deny or raising entry lists its addresses or carries the client-signed `addressesUnknown`. | Other moved rules |

### Purpose and contract

Profile 2 adds two kinds of asset in scope: cloud accounts and resources, and repositories.

An identifier can also be a cloud account, a cloud resource, or a repository path and its host.

The enforcement point gives:

- for a cloud call: the provider, the account that owns what the call touches in its one canonical form, the region, and every resource the call touches in the provider's canonical form, or the statement that it acts on resources it does not name; a call across accounts or regions is asked once for each, and runs only when every answer allows;
- for a repository action: the canonical current full name the forge (the code host) gives the repository, after renames, transfers and ID forms, and, for a fetch, its address and port.

### Selectors and case

```json
{"kind": "cloudAccount", "provider": "example-cloud", "account": "prod-account-1", "regions": ["global", "region-1"]}
{"kind": "cloudResource", "provider": "example-cloud", "account": "prod-account-1", "id": "res:example-cloud:bucket/Evidence", "regions": ["region-1"]}
{"kind": "repository", "path": "git.example.com/team/App", "match": "exact", "services": [{"protocol": "tcp", "ports": ["22", "443"]}]}
```

**Case. Decided by the lead, owner may overrule (R5).** Case follows the entry's role. There is no marker.

| Part | Allow entries, and criticality entries below the default | Deny entries, and criticality entries at or above the default |
|---|---|---|
| DNS names, including a repository path's host | Lowered by the builder; matched without ASCII case. | The same. |
| UUID-shaped account IDs | Lowered (RFC 9562); matched without case. | The same. |
| Other account IDs, resource IDs, a repository path after its host | Kept as written; matched byte for byte. | Lowered by the builder (`lowered`); upper case refused by the validator (`not_canonical`); matched without ASCII case. |

Targets are never rewritten. An allow entry matches only the spelling the client wrote, which fails closed. A deny entry, or a criticality entry that raises, matches every case spelling, so an ordinary spelling from a cloud tool can never miss it.

**Cloud accounts and resources.**

- `account`: 1 to 128 characters from ASCII letters, digits, `.`, `_`, `:` and `-`. Else `cloud_account_invalid`.
- `regions`, on `cloudAccount` and `cloudResource` selectors: sorted, unique tokens. `global` stands for services that have no region. Allow entries and criticality entries below the default need a non-empty list (X20). In deny entries and criticality entries at or above the default, a `cloudAccount` entry may leave it out, which means every region, including `global` and regions opened later; a `cloudResource` entry carries none and matches in every region. An empty list, or a missing one where it is needed, is `cloud_regions_empty`.
- `cloudResource.id`: 1 to 2048 printable ASCII characters (0x21 to 0x7E) other than `*`, `?` and `%`, so neither a wildcard nor a percent-encoded separator can hide a path. Else `cloud_resource_invalid`. The core does not parse provider syntax. In deny entries and criticality entries at or above the default, the builder strips trailing `/` and `:` (`widened_deny`), and the validator refuses them (`not_canonical`), so a prefix written `bucket/evidence/` has one meaning (X8).
- `cloudResource.account` is optional in allow entries and in criticality entries below the default; without it the entry applies in every account, and an allow entry gets the note `resource_any_account`. It is not written in deny entries or in criticality entries at or above the default, which match the resource in every account: the builder drops it (`widened_deny`), and the validator refuses it (`not_canonical`).
- **A cloud target** is `{provider, account, region, resources, anyResource?}` (X2). `account` is the account that owns what the call touches, in the provider's one canonical form, whatever account signs the call. `region` is the region of what it touches, or `global`. `resources` lists every resource the call touches, in the provider's canonical form (A13-1), byte-sorted and unique (else `cloud_resource_invalid`), at most 256. It is empty only when the call touches no existing resource, such as a create or a read of account settings. `anyResource: true` says the call acts on resources it does not name: by filter, by tag, or on all. A call across several accounts or regions is asked once for each, and runs only when every answer allows. Target values follow the entry grammars, so a resource `"*"` is `cloud_resource_invalid`.
- **Allow:** a `cloudAccount` selector allows a target with the same provider and account and the region in `regions`. A target that names resources and has no `anyResource` is also allowed when each resource equals the `id` of a `cloudResource` selector with the same provider and the region in its `regions`, and the same account when the selector names one.
- **Deny:** a `cloudAccount` entry matches the same provider and account, in a listed region or in any region when it lists none. A `cloudResource` entry matches the same provider, in any account and region, when a listed resource equals `id` or starts with `id` followed by `/` or `:`, compared without ASCII case. With `anyResource`, every `cloudResource` entry for the provider matches, so a bulk or filtered call never reaches a denied resource, and never as a needs-approval answer.
- **Criticality:** entries at or above the default match as deny entries do; entries below the default match as allow entries do.
- **Providers.** `buildGrant` and `grantFromRoe` refuse a deny or criticality entry naming a provider no allow entry uses (`provider_not_in_scope`), because it is almost always a misspelling. The validator and sub-grants do not apply this.
- Allow `cloudAccount` selectors with the same provider and account merge, with the union of regions. A `cloudResource` allow selector that another allow selector contains (section 5) is dropped (`dropped_redundant`), and the validator refuses it (`not_canonical`) (X10).

**Repositories.**

- `path`: a canonical DNS name (3.3.1), then one or more `/` segments of ASCII letters, digits, `.`, `_` and `-`, none empty and none `.` or `..`, with no trailing `/`. No scheme, user, port, query or fragment (`repository_scheme`). No segment ends in `.git`, in any case (`repository_git_suffix`). The builder removes an `https://` prefix. Else `repository_invalid`. A target follows the same grammar and is never rewritten, so `team//secret` or `team/x/../secret` is a parse failure and a deny decision.
- `match`: in allow entries and criticality entries below the default, `exact` (that repository) or `below` (every repository under the path, not the path itself). In deny entries and criticality entries at or above the default, only `path_and_below`; the builder reads `exact` and `below` there as `path_and_below` (`widened_deny`).
- **What `path_and_below` covers.** An entry on `H/S1/.../Sn` covers a target on host `H` whose first segments are `S1` to `S(n-1)`, followed by a segment that equals `Sn` or starts with `Sn.`, with anything below it, compared without case. So a deny on `team/secret` also denies `team/secret/issues`, `team/secret.wiki` and `team/secret.wiki/home`, the paths a forge uses for one project. It also covers every proper ancestor on `H` (`H/team`), because an action on an organization or group, such as a code search, reaches every repository in it (X6). The builders refuse an allow `exact` entry on such an ancestor (`repository_allow_above_deny`).
- **Identity.** The path is the forge's canonical current full name. Item 13 resolves renames, transfers and numeric IDs before asking (A13-5), and item 16 does the same on the wire (A16-5).
- **Fetches (X3).** A repository target may carry `fetch: {address, port}`, the TCP connection that fetches it. The decision then also runs the deny step on that address and the names `resolutions` give it, refuses a forbidden address (`address_range_forbidden`), and needs a special-class address's class in `targets.acknowledgedRanges` (`address_special_not_allowed`). The port must be in the matched repository selector's services (`port_not_allowed`). No allow domain selector on the forge host is needed, so the forge is never opened to network testing.
- **Across kinds.** A repository target's host is one of its names: domain deny entries and the metadata names apply to it. The root builders refuse an allow domain selector that matches the host of a repository deny entry (`repository_deny_host_allowed`), and note an allow prefix beside a repository deny entry (`repository_deny_with_prefix`), because the core cannot see which path a plain connection fetches. Item 16 sends every fetch as a repository target (A16-6) and checks paths on the wire (A16-5).

### Other moved rules

- **The engagement body (3.2).** Each `repository` allow selector carries `services`, like `domain` and `ipRange` selectors.
- **Names (3.3.1).** The DNS name grammar is also used by repository hosts.
- **Metadata endpoints (3.3.6).** A repository selector whose host is a listed metadata name is refused (`metadata_endpoint_in_scope`).
- **Services (3.3.7).** A repository selector's services hold `tcp` only. Cloud actions are judged by the action rules (3.3.11), and no cloud selector carries services. Repository selectors follow the canonical-form rule of domains, with section 5's repository rows, so `[below team]` and `[below team, exact team/app]` with the same services build to the same bytes (X10).
- **Addresses of cloud entries (3.3.10, X1).** Each deny entry and each criticality entry at or above the default whose target is a `cloudAccount` or a `cloudResource` carries `addresses` or `addressesUnknown`. With `addresses`, the entry also matches every target address and fetch address inside them. Every fetch decision of a chain that holds an `addressesUnknown` entry says so.
- **Identifiers (3.3.11).** A cloud target gives the account (with provider and region), and each listed resource. With `anyResource`, the level is at least the highest of the default and every `cloudResource` entry for the provider. A repository target gives the path and its host, and for a fetch, its address and the resolution names that hold it.
- **Canonical form (3.4).** Selector order by kind: `domain`, `ipRange`, `cloudAccount`, `cloudResource`, `repository`. Cloud accounts sort by provider, account, then `regions` (absent first); resources by provider, account (absent first), id; repositories by path, then match. Then the JCS bytes. Cloud regions of the same account are joined. `regions` is a token list, sorted and unique. The report notes include `resource_any_account` and `repository_deny_with_prefix`.
- **Tokens (3.3.16).** Providers and regions are tokens.
- **Sub-grant identifier order (3.7).** After the network identifiers come the cloud account, each resource, the repository path and its host.
- **Targets (3.8).**
  - Exactly one kind. A network target has any of `host`, `address`, `aliases`, `nameBound`, `protocol` or `port`. A cloud target has `cloud`, an object. A repository target has `repository`, a path string, and optionally `fetch`, `{address, port}`. No kind: `target_missing_kind`. More than one: `target_kind_ambiguous`.
  - **Cloud:** `provider`, `account`, `region` and `resources` are required; `anyResource` is `true` only. Other kinds must not have `protocol` or `port` (`target_port_not_applicable`).
  - A fetch address is matched through `resolutions` as a network address is, and `resolutions` are required for a fetch.
  - Deny step: domain entries also match a repository target's host.
  - Asset step: cloud and repository targets must match their allow selectors, else `asset_not_allowed`.
  - Service step: a fetch's port must be in the matched repository selector's services.
  - Address safety: a fetch follows the fetch rule above.
  - **Typed wrappers.** One typed method per target kind. Required members are non-optional parameters: `time`, `provider`, `account`, `region` and `resources` for a cloud target; `time` and the path for a repository target. `anyResource` and `fetch` use the language's absent form.
- **Limits (3.9).** At most 256 cloud `resources` in a target.
- **RoE mapping (3.10).** `targets.cloud.accounts[]` maps to `cloudAccount` selectors. `targetSelectors` also maps RoE deny and criticality pointers to cloud and repository selector objects, which the template can only write as strings.

### Error codes moved from profile 1

| Group | Codes |
|---|---|
| Cloud and repositories | `cloud_account_invalid`, `cloud_resource_invalid`, `cloud_regions_empty`, `repository_invalid`, `repository_scheme`, `repository_git_suffix` |
| Builders only | `repository_allow_above_deny`; root builders only: `provider_not_in_scope`, `repository_deny_host_allowed` |
| Target parse (decision reasons) | `target_missing_kind`, `target_kind_ambiguous`, and the cloud and repository codes above |
| Report notes (never refusals) | `resource_any_account`, `repository_deny_with_prefix` |

### Narrowing (section 5)

Assets: for a repository, every protocol and port a child selector allows is allowed by the union of the parent selectors containing it, as for a domain.

| Child selector | Inside the parent when |
|---|---|
| `cloudAccount` | same provider and account, regions a subset |
| `cloudResource` | a parent `cloudAccount` with the same provider and account (the child names one) and regions a superset; or a parent `cloudResource` with the same provider and id, byte for byte, an `account` absent or equal, and regions a superset (X20) |
| repository `exact c` | parent `exact c`, or `below p` with `c` starting `p/` |
| repository `below c` | parent `below p` with `c` equal to `p` or starting `p/` |

Line 6 of the list above changes both cloud rows to "regions a subset".

**Criticality.** A child entry at or above the child's default matches a parent entry when it is the parent's target in that role's form: lowered, `path_and_below`, no resource account or regions, with any `addresses`.

**Why the criticality rules hold.** An entry's role changes how it matches: at or above the default it matches without case, below and above the path, and in every account and region, which is never less than the same target matches below the default. Take any identifier.

- If parent entries match it, take the highest, E. E's child entry either keeps E's form and role, or is in the at-or-above form. Either way it matches everything E matched, at a level at least E's. So the child's level is at least the parent's.
- If no parent entry matches it, the parent gave its default. A child entry that matches it is either a new entry, at least the parent's default, or a parent target written in the at-or-above form, at least the child's default. With no match, the child's default applies. Either way the level is at least the parent's default.

### Threat model and what it will not do

- A client's mistake caught at build time includes a misspelt provider.
- Item 1 does not express forge ports in repository paths, or repositories reached by address.
- It does not parse provider resource syntax.

### Vectors moved from profile 1

- **Repositories** (`in-scope`, `refusals`): a deny on `team/secret` against `team/secret/issues`, `team/secret.wiki`, `team/secret.wiki/home` and `TEAM/Secret` (all `hard_denied`); `team/secret.git/info/refs` refused at parse; `.GIT`, a trailing slash and an empty segment; an `exact` deny widened; an allow entry with capitals matching only its own spelling; a domain deny on the host against a repository target; an allow domain over a repository deny host (`repository_deny_host_allowed`); an allow prefix beside a repository deny (`repository_deny_with_prefix`); `team` above a deny on `team/secret` (`hard_denied`), and an allow `exact team` there (`repository_allow_above_deny`); fetches of an allowed and a denied repository, a fetch on a port outside the selector's services, and a fetch to a private address without the acknowledgement; `[below team]` against `[below team, exact team/app]` and `[below team, below team/sub]` (same bytes).
- **Cloud** (`in-scope`, `refusals`): a call with `resources: []` (allow); `anyResource` with a resource deny for the provider (`hard_denied`), with an approval token (still `hard_denied`), and under a `critical` resource entry with a `dataModification` token (`critical_prohibits_action`); a deny written `bucket/evidence/`, stored without the slash, against `bucket/evidence/file1` (`hard_denied`); a continuation after `/` and `:`; the same ID under another account (`hard_denied`); a resource with different case against a lower-case deny entry and against a critical entry (both match), and against an allow entry (`asset_not_allowed`); `*`, `?` and `%` in a resource; a `global` target against a deny entry without regions; an empty `regions`; a misspelt provider in `buildGrant`; a resource allow selector with an account beside the same one without (same bytes).
- **Deny inside allow:** a `cloudResource` deny whose database sits at a listed private address, reached over the network (`hard_denied`).
- **Narrowing:** a child `cloudResource` with regions inside a parent `cloudAccount` (accepted), and one with a region the parent lacks (refused).
- **E2:** redundant repository and cloud resource selectors build to the same bytes or are refused.
- **E1:** the template's `/targets/cloud` section carried, with no waiver.

### Usability tests moved from profile 1

Each grant also follows the profile-1 defaults its usability tests use: rate limits, one escalation contact, and `timeoutBehavior` `deny` at every level.

- **U3. A cloud account with one production database that must never be touched.** Test `u3_cloud_account_with_denied_database`.
  - Grant: zone `UTC`. Allow `cloudAccount` `example-cloud` / `123456789012`, regions `global`, `region-1`, `region-2`. Deny `cloudResource` `example-cloud` `res:example-cloud:db/prod-orders` and the name `prod-orders.db.example.com`, both `production_database`. Statement: `production_database` `listed`, the rest `none_in_scope`. Default `production`. Allowed `bounded_exploitation_attempts`, `passive_reconnaissance`; approval `configuration_change`; classes as U2. Resolution: `prod-orders.db.example.com` at `198.51.100.7`.
  - A read of the account's settings in `region-1`, which touches no resource (`resources: []`): allow.
  - A list of every database in `region-1` (`anyResource: true`): `hard_denied`, because the denied database is among them.
  - A delete of every snapshot older than 7 days, by filter (`anyResource: true`, `configuration_change`): `hard_denied`, never `needs_approval`.
  - A modify call on `res:example-cloud:db/prod-orders` with `configuration_change`: `hard_denied`.
  - A read of `res:example-cloud:db/prod-orders/snapshot-1`: `hard_denied`.
  - A copy of `snapshot-1` into account `210987654321`, asked once per account: the source question is `hard_denied`, so the call does not run.
  - `"resources": ["*"]`: `cloud_resource_invalid`.
  - The database endpoint by name on TCP 5432, and `198.51.100.7` by address: both `hard_denied`.
  - A bucket owned by account `210987654321`: `asset_not_allowed`.
  - The denied database ID reported under account `210987654321`: `hard_denied`, because resource deny entries match in every account.
  - With the deny replaced by a `critical` criticality entry on the same ID, the filter delete is `critical_prohibits_action`.
  - With `10.0.0.0/16` (TCP, `private_use`) also allowed, both deny entries must list addresses or carry `addressesUnknown`, and `nat64Prefixes` becomes required. With the resource deny listing `10.0.5.7/32`, the database's private address, `10.0.5.7` on TCP 5432 is `hard_denied`.
- **U4. Code review of three repositories on a public forge, one of them secret.** Test `u4_code_review_with_secret_repository`.
  - Grant: zone `UTC`. Allow `example-forge.test/acme/app`, `example-forge.test/acme/api` and `example-forge.test/acme/web`, each `exact` with TCP 22 and 443. Deny `example-forge.test/acme/secret` (`path_and_below`, category `other`, reason "signing keys and customer data"). Statement: all six `none_in_scope`. Default `production`. Allowed `source_code_review`; classes empty. No network selector, so no `nat64Prefixes`.
  - `example-forge.test/acme/app` with `fetch` `{198.51.100.40, 443}`: allow. The same on port 22: allow. On port 80: `port_not_allowed`.
  - `example-forge.test/acme/secret` fetched: `hard_denied`. `acme/secret.wiki` and `ACME/Secret`: `hard_denied`.
  - `example-forge.test/acme`, an organization-wide code search: `hard_denied`, because it reaches the secret repository.
  - `example-forge.test/acme/Api`: `asset_not_allowed`, because allow paths match byte for byte.
  - A plain network target to `example-forge.test` on TCP 443: `asset_not_allowed`. The forge is never opened to network testing, and a request adding an allow domain selector for it is refused (`repository_deny_host_allowed`).

### Compatibility notes moved from profile 1

- UUID case follows RFC 9562.
- Package URLs were considered and not used: they name packages, not repositories.

### Known limits moved from profile 1

- **The contract.** Accounts and paths the core is not given are item 13's and item 16's to supply (A13-1, A13-5, A16-5, A16-6).
- **Lowering needs every identifier.** A resource or repository drops below the default only when its account or host is listed there too.
- **A region is the resource's region.** "Calls signed in this region" cannot be said.
- **Repositories.** The core trusts the path it is given. Item 13 resolves renames and numeric IDs (A13-5), and item 16 checks paths on the wire (A16-5). Commits pushed to one fork can be read through another fork's path.

### Outcome lines for later items

Four outcome lines in the program's amendments wait for this profile. In plain words:

- **A13-1 (item 13).** A cloud call is asked with the account that owns what it touches, in one canonical form per provider, the region, and every resource in the provider's canonical form with no wildcard segments and no percent-encoding. A call by filter, by tag or on all resources sets `anyResource`. A call across accounts or regions is asked once for each. A call the adapter cannot map this way is refused.
- **A13-5 (item 13).** The adapter resolves every repository a tool touches to its canonical current full name, following renames, transfers and numeric IDs. An action whose path it cannot resolve is refused.
- **A16-5 (item 16).** A connection to a forge that serves a denied repository is refused unless the gateway sees the request path, resolves it the same way, and finds it outside every denied repository and every path above one.
- **A16-6 (item 16).** Every repository fetch is asked as a repository target with its `fetch` address and port, never as a plain network target.
