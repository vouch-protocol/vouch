# Item 1 build notes

Notes from building item 1 of the Vouch Protocol engagement grant (profile 1).
Each entry is a place where the design record was ambiguous or had a hole,
the reading the build took (the stricter one), and why.

## Time

Built in `core/vouch-core/src/engagement/time.rs` and `time/`, behind the
`engagement` feature, against the record at `c6de15b00` (round 5).

### Zone data

- The zone data is the IANA release 2026f, bundled by `jiff-tzdb` 1.0.0 and
  read by `jiff` 1.1.1 (both pinned exactly). The accepted names come from the
  release's own `zone1970.tab` and `zone.tab`, downloaded as
  `tzdata2026f.tar.gz` (SHA-256
  `01b4a91cec5167ed48c11e8ab78f2048cead78ce94b0cafcad0ae8c5a3044d3d`). The
  release's signature file was not checked, because no IANA key was at hand;
  the generator instead checks the release name against the bundled crate and
  cross-checks the host's own 2026f copy (tab files byte for byte, every link).
- Link lines live in two files of the release, `backward` and `etcetera`
  (`GMT` links to `Etc/GMT` in `etcetera`). The generator reads both and fails
  if any other data file holds a link. `backward` also holds Rule and Zone
  lines (`EST5EDT` and friends are zones there); those names are legacy names
  with no link target.
- The vectors' release record is `test-vectors/engagement-grant/time/versions.json`,
  not the top-level `versions.json`, so this builder does not collide with
  the others. It holds the source files' SHA-256, the bundled data file's
  SHA-256 and the accepted list's own SHA-256.
- The vector oracle reads the zone with CPython's `zoneinfo` from the very
  bytes `jiff-tzdb` bundles, never from the host's zone path (V18). The two
  grants built on an older release (Vancouver and Havana under 2025b) take
  their schedules from the `tzdata` Python package at 2025b, read as bytes.
  The Ojinaga grant before 2022g is a constant `-06:00`, from that release's
  NEWS entry.

### Grant times and bounds

- In a grant, a time's own parser code comes before `not_canonical`: a
  fraction is `time_fraction_not_allowed`, `-00:00` is `time_offset_unknown`,
  an offset beyond 14:00 is `time_offset_out_of_range`, and only a valid time
  in the wrong form is `not_canonical` (3.4's general rule).
- A validated grant's bounds are UTC, so a bound written with `Z` needs no zone
  check. A bound written `+00:00` is `not_canonical`. A bound with a non-zero
  offset gets the zone check first (`time_offset_mismatch`), then
  `not_canonical`.
- Equal bounds are an empty interval and refused: `validity_inverted`,
  `window_inverted`, `pause_inverted`.
- A pause missing `start` or `end` is `time_invalid` at the missing member.
- In a zone other than `UTC`, a window must end by 9999-12-30T22:00:00Z, the
  last instant the zone data covers (`time_invalid`). A `UTC` window may run
  to 9999-12-31T23:59:59Z.
- A local time written without an offset is `time_invalid`, and the detail
  gives the offset to add: one, both for a repeated hour, and a plain "does
  not exist" for a skipped one.
- A local reading whose local time falls outside 0001 to 9999 is left out of
  `localTimes` (for example `validFrom` 0001-01-01T00:00:00Z in New York).
- `localTimes` is sorted by path. `build_window` adds `validFrom` and
  `validUntil` when the caller passes their paths.

### Zone names

- An empty zone name is `missing_time_zone`, like a missing one.
- A name accepted in another capitalization is fixed by the builder and
  reported as `zone_renamed`. Capitalization is ASCII only: a name with
  non-ASCII letters is `time_zone_unknown`.
- Legacy and fixed-offset names are refused in any capitalization.
- `time_zone_data_outdated` compares release names as text ("2027a" is newer
  than "2026f"). A recorded release that is not `YYYYx` is
  `data_version_invalid`.

### Offset schedule

- The schedule records offset changes only. A change of abbreviation or
  daylight saving flag at the same offset (Vancouver on 2026-11-01, PDT to
  MST) is not an entry.
- A recorded schedule's shape is checked before it is recomputed: a missing
  entry member is `not_canonical`, an unsorted list or two alike neighbours is
  `not_canonical` at the entry, the first `from` must be the window's start and
  every `from` must lie inside the window. A difference after recomputing is
  reported at the list path.
- With no recorded release, a schedule that differs is
  `time_zone_rules_changed`.

### Weekly hours

- Day names are lower case only (`mon`); `HH:MM` is two digits each.
- Shorthand never takes `24:00`; an arc's `until` may be `sun 24:00` only.
- Repeated shorthand days add nothing and are accepted.
- An arc missing `from` or `until`, or a shorthand item missing `days`,
  `start` or `end`, is `weekly_invalid` at the missing member.
- An item that holds any of `days`, `start` or `end` is read as shorthand, so
  an item mixing both forms is `unknown_member` at the arc member.
- Writing the canonical arcs in another order is not a rewrite (sorting is
  the canonical form). Splitting, joining or repeating arcs is `merged`; a
  list that covers the whole week is `dropped_redundant`.

### Pauses and limits

- `maxRunMinutes` outside 1 to 2^53 - 1 is `wrong_type` (the record gives no
  range code). `minClockSkewSeconds` outside 1 to 120 is
  `clock_skew_invalid`. Integer literals only: `20.0`, `2e1` and `-0` are
  `wrong_type`.
- Unknown members are reported first, the byte-smallest one.

### The time step

- `time_invalid` is the first reason the time step checks: a skew outside 0
  to 120, a scan that leaves the representable range, or a local reading
  outside it. Section 4's "Target parse" row lists the time codes as decision
  reasons.
- The skew scan checks both ends, every whole UTC minute, and every bound in
  between (validity, window, pause and offset-change instants). Weekly edges
  fall on whole UTC minutes because every recorded offset is whole minutes.

### Round 5 fixes

- **Y4.** A run that starts earlier than the later of the grant's `validFrom`
  and `window.start` is `run_start_invalid`. Each grant checks its own bounds.
  Vectors: `e5_run_before_child_window_parent` and `_child` in
  `decisions.json`.
- **Y5.** A weekly closure ends a run like a pause: every instant from
  `runStartedAt` to `t + skew` must lie inside the weekly hours, read through
  the recorded schedule, else `run_spans_pause`. The split at Monday 00:00 is
  no closure. A grant with `weekly` and no `runStartedAt` asks for `runStart`.
  Vectors: `u1_weekly_closure_ends_run` and `y5_monday_split_is_no_closure`.
- **Z7.** `timesAreUtc` is a top-level request member; the window builder
  takes it as an input. As the record has it (3.3.14), each item of a
  request's `weekly` list is an arc or a shorthand object, and the builder
  takes the union of all of them. This replaces the first round 5 note, which
  refused a shorthand object inside the list. Stricter reading kept: the
  `weekly` value itself is always a list, so a bare shorthand object is
  `wrong_type`, with a detail that says to put it inside a list. A grant never
  holds shorthand (`not_canonical`).
- **Z8.** In a sub-grant, the builder-input offset rules apply only to bounds
  the request supplies. `build_window` takes the list of window members copied
  from the parent: copied bounds are read as the canonical grant times they
  already are. Copied pauses are cut to the child's window, and a copied pause
  wholly outside it is dropped. Cutting is not a rewrite, because a copied
  member is listed in `builderFilled` (3.4: a filled member is never also a
  rewrite).
- **Z9.** `delegationMatrix.effectiveFrom` gets the window bounds' offset rule:
  `parse_zoned_bound_input` (builder) and `parse_zoned_bound` (validator) take
  the window's zone. The record walker calls them with the zone that
  `build_window` returns, and adds the `converted_to_utc` rewrite and the
  local reading itself. Vectors: `zonedBounds` in `windows.json`.
- **Z10.** When the skew scan fails at several instants for different reasons,
  the reason is the first in step 3's list, whatever instant it came from.
  Vectors: `z10_first_reason_in_list_order` and
  `z10_weekly_at_low_end_window_at_high_end`.

## Names and addresses

This part covers the value rules of 3.3.1 to 3.3.8, with the limits of 3.9 and the pinned data of 3.11 that touch them, and every code of section 4 they give.

### What is built

All of it sits in the Rust core behind the `engagement` feature, and builds without `std`.

- `core/vouch-core/src/engagement/names.rs`: the refusal type and every code, DNS names (3.3.1), domain selectors and wildcards (3.3.2), the canonical allow set for domain selectors (3.3.7), builder shorthand, and the Public Suffix List version check (3.11).
- `names/punycode.rs`: RFC 3492, written here. `names/public_suffix.rs`: the list's algorithm over a generated table.
- `core/vouch-core/src/engagement/addresses.rs`: addresses (3.3.3), prefixes (3.3.4), the carrying ranges and ISATAP, special and forbidden ranges (3.3.5), the cloud metadata table and its version check (3.3.6, 3.11), `nat64Prefixes`, an entry's `addresses`, `acknowledgedRanges`, aggregation and overlaps.
- `addresses/services.rs`: services and protocols (3.3.7, 3.3.8).
- Generated tables: `names/public_suffix_table.rs` (MPL-2.0, see `licenses/NOTICE-PUBLIC-SUFFIX-LIST.md`), `names/separators.rs` and `addresses/tables.rs`.

### Pinned data

| Data | Version | SHA-256 |
|---|---|---|
| Public Suffix List | commit `d729554e29b6cf14f822b83daea8bcfd79b81df3`, `2026-12-21_22-43-22_UTC`; 10628 rules, 11101 keys | `c9a9817dacf6d7c9b1a7032a506028a5c075b73b9a6800a3bf88ef09aa5301ef` (the `.dat` file) |
| Separator set | Unicode 15.1.0, 35 code points in 14 ranges | `26b7e014a604834f42849c8b22e77afe5fb5cf32950989701edd2154f3ae9bc7` |
| Special ranges | profile `vouch-engagement-grant/1`, with round 6's two IANA entries, and loopback forbidden since round 21 | `236835e85d5619ec4fcdd48d00286146cab4a4f0ce7b32f5dc3229d5276aa448` |
| IANA registries, read once on 2026-12-22 | IPv4 and IPv6 special-purpose registries | IPv4 `eb6a86019369dfaa928ce6122a9ffa64a60478654ea3122efd146892695d955b`, IPv6 `bf56772aef97fbf9b4a27c98b8511f2bb1ba96da4b9ccc12ab203a2496faba66` |
| Cloud metadata table | version 1, 8 entries | `1b673309e78b54f0092e71b42fc29f2bd017b7bb4813520f1444e9667175c16b` |

Each table hash is the SHA-256 of the JCS form of the table's JSON. `test-vectors/engagement-grant/versions.json` records all of them. The suffix-list table is 292,802 bytes of source; the record guessed 200 to 250 KB.

### Round 5 (Y11, Z1 to Z6, Z11)

- **Y11.** Profile 1 takes `domain` and `ipRange` selectors only. `SelectorKind::parse` gives `kind_not_in_profile` for `cloudAccount`, `cloudResource`, `repository` and any other kind, with an empty path that the caller prefixes. An acknowledgement that no allow block overlaps is reported by `unused_acknowledgements`, so the builder drops it (`dropped_redundant`) and the validator refuses it (`not_canonical`).
- **Z1.** Addresses and prefixes sort by number: IPv4 first, then the address value, then the length. `Address` and `Prefix` derive that order, and aggregation, `nat64Prefixes` and entry `addresses` use it.
- **Z2.** `nat64Prefixes` is `"none"` or a non-empty list of IPv6 prefixes. A prefix inside another, or repeated, is dropped (`dropped_redundant`), and the validator says `not_canonical`. The record's update adds the lengths (32, 40, 48, 56, 64, 96) and makes an overlap with the carrying table `nat64_prefix_invalid`.
- **Z3.** The carrying-range and metadata checks run on aggregated blocks: `check_allow_block` takes a block of the aggregated allow set, and `build_entry_addresses` aggregates before it checks.
- **Z4.** A prefix longer than /64 is checked against the four ISATAP blocks of its own /64: the /96 blocks whose bits 64 to 95 are `0:5efe`, `100:5efe`, `200:5efe` or `300:5efe`. Each counts as a carrying range, with the same overlap rule. Prefixes of /64 or shorter always hold ISATAP addresses, so they are not refused for it.
- **Z5.** The caps apply after canonicalization: 256 port ranges per protocol after merging, 64 NAT64 prefixes after dropping, 64 blocks in an entry's `addresses` after aggregation.
- **Z6.** Two same-shape allow domain selectors whose `approvalReference` or `thirdPartyAuthorization` differs, or where one lacks it, are `duplicate_entry` at the later input's index. Services reduction never reduces or drops a selector that carries `thirdPartyAuthorization`.
- **Z11.** A name equal to a private-section suffix counts as third-party, the same as a name under one. `github.io` itself needs `thirdPartyAuthorization`.

### The record update (`c6de15b00`)

- An overlap of a listed NAT64 prefix with the carrying table, or a /96 on an ISATAP block, is now `nat64_prefix_invalid`. The detail names the range the prefix overlaps.
- The ISATAP rule's /96 exception is the deny exception: a deny prefix or an entry's `addresses` block that strictly contains a whole ISATAP /96 is kept. An exactly equal /96 is refused, in allow and deny alike.
- A builder writes the `third_party_selector` note for each allow selector that carries `thirdPartyAuthorization`.
- New codes `data_version_invalid`, `public_suffix_list_outdated` and `cloud_metadata_outdated`, with two helpers: `check_public_suffix_list_version` and `check_cloud_metadata_version`. A grant recording a newer list or table than the core's is refused; an older or equal one passes.
- Builder shorthand for addresses: `shorthand_family` sorts a string into prefix, address or name, and each family gives its own codes.
- The 1 MiB limit covers the whole grant and request text. It is checked where the text is parsed, outside these modules.

### Ambiguities, and the reading taken

Where the record left a hole, the stricter reading was taken.

1. **Rule order across labels.** Each part of rule 6 (empty, then too long, then not a host label) runs over every label before the next part, and rule 11 runs on every label before rule 12. So `xn--<faß>.xn--0.example` is `host_bad_a_label`, not `host_deviation_character`.
2. **The validator's codes.** A value the parser refuses gets the parser's own code in the validator too. A value the parser accepts but would rewrite (upper case, a non-canonical address, an unsorted list) is `not_canonical`.
3. **Aliases.** A target alias may end with one dot, which is stripped before matching. Two dots are refused as `host_trailing_dot`.
4. **A-labels in targets.** `xn--` and the Punycode are matched without ASCII case in targets, because targets are never rewritten. Entries are lowered first, so they are always compared exactly.
5. **Rule 11's reach.** Rule 11 checks what the record lists: valid Punycode, at least one non-ASCII code point, an exact round trip, and no separator. A label that decodes to a code point UTS 46 disallows or maps (U+0080, for example) passes. Such a name cannot resolve, so it never widens scope. A full UTS 46 table would be a new dependency or a large generated table.
6. **`0x` alone.** In a name, `0x` alone is not a number (the shared `did_web` reader agrees with WHATWG here; C's inet_aton would read it as 0). So `0x` is `host_single_label` and `0x.0x` is `host_numeric_tld`. Both are refused either way.
7. **Third parties.** The check runs in builders only, on allow entries only. `thirdPartyAuthorization` on a deny or criticality entry is `selector_form_not_allowed`, because the record allows it only on allow entries.
8. **`maxDepth` where it does not belong.** `maxDepth` on any selector other than an allow `all_subdomains` one is `max_depth_invalid`.
9. **NAT64 and ISATAP.** A NAT64 /96 that lands on an ISATAP block is `nat64_prefix_invalid` too, since its addresses would carry an IPv4 address both ways. `[]` is `missing_nat64_prefixes`; another string than `"none"` is `nat64_prefix_invalid`.
10. **An entry's `addresses`.** Only prefixes are taken there, never the address shorthand, because the entry is an object form and the record gives shorthand only to the three name lists. The refusal path of a block is its first source's index.
11. **Selector order.** Domain selectors sort by name bytes, then the policy token, then `maxDepth`. The canonical allow set is written in that order.
12. **The PSL boundary case for stage 4.** The vector plan asks for `single_level` on a name with a private-section rule one label below it. The pinned list gives `amazonaws.com`, with the private rule `us-east-1.amazonaws.com`.
13. **Port ranges.** `443-443` is `port_invalid`, because the record says the first port is below the second.
14. **The metadata table's sources.** Version 1 holds the record's addresses and credential endpoints, plus the metadata host name one of the record's sources publishes, pinned to `169.254.169.254`. Each source is named in words. The sources were not fetched (only the IANA registries were to be read), so the stage-4 check that every listed endpoint is in the table is still open.

### Differences from the IANA special-purpose registries

The registries were read once, on 2026-12-22. Every difference is listed; none was resolved by guessing. Round 6 added the two missing entries the record now names (`100:0:0:1::/64` in `discard_only`, `2001::/23` in `ietf_protocol`); the comparison was not run again, because no copy of the registries is kept and nothing is downloaded during a build.

Entries that are not globally reachable and were missing from the table, both added in round 6:

- `100:0:0:1::/64` (Dummy IPv6 Prefix).
- `2001::/23` (IETF Protocol Assignments). It holds `benchmarking` `2001:2::/48` and the carrying range `2001::/32`, so classes nest now.

Globally reachable registry entries that sit inside a table class (the whole block still needs its acknowledgement, which fails safe):

- `192.0.0.9/32` (Port Control Protocol Anycast) and `192.0.0.10/32` (TURN Anycast), inside `ietf_protocol` `192.0.0.0/24`.
- `2001:1::1/128`, `2001:1::2/128`, `2001:1::3/128`, `2001:3::/32`, `2001:4:112::/48`, `2001:20::/28` and `2001:30::/28`, inside `ietf_protocol` `2001::/23` since round 6.

Globally reachable registry entries that are not in the table (no change is needed for these):

- `192.31.196.0/24`, `192.52.193.0/24`, `192.175.48.0/24`, `2620:4f:8000::/48`.
- `2001:10::/28`, deprecated in 2014 (inside `2001::/23` since round 6).

Table entries that are not registry entries: `site_local` `fec0::/10`, forbidden `224.0.0.0/4` and `ff00::/8`, and the carrying ranges `::/96` (IPv4-compatible) and `::ffff:0:0:0/96` (SIIT, RFC 2765, since obsoleted by RFC 6145).

### Left for the integrator

- The refusal type lives in `names.rs` for now. Grant-level code should move it to a shared place.
- `wrong_type` already exists in `root_of_trust.rs` with another meaning (a credential type). The two should not be confused in reports.
- The fuzz workflow's target matrix needs the five new targets.
- `versions.json` must be merged with the time builder's zone fields.
- DIDs (the `did:web` spelling of 3.3.1) are not built here.
- Grant-level rules that use these helpers are not built here: the hard-deny merges, `allow_inside_deny`, the 1 MiB and entry-count limits, a missing `nat64Prefixes` member, request-wide `targets.services` and `builderFilled`, and the `dataVersions` checks beyond the two helpers.
- `cargo clippy -- -D warnings` fails on files outside this work under the current toolchain (delegation, proof JSON, robotics, session voucher). The engagement modules have no findings.

### Tests and vectors

- Unit and property tests: `cargo test --features engagement --lib engagement::` in `core/vouch-core`, 75 tests (135 with the time module after round 6). Property tests use proptest with fixed seeds and no persistence file.
- Value vectors: `python -I scripts/gen_engagement_value_vectors.py` writes `names.json`, `selectors.json`, `addresses.json`, `prefixes.json` and `services.json` in `test-vectors/engagement-grant/`. The expected codes are written by hand; canonical forms, A-labels, embedded addresses, aggregation, overlaps and the canonical allow set are computed in Python without the core. The core's tests check every case. `public-suffix.json` comes from `scripts/gen_public_suffix_table.py`.
- Fuzzing: five cargo-fuzz targets (`engagement_names`, `engagement_a_labels`, `engagement_addresses`, `engagement_prefixes`, `engagement_services`), seeded by `fuzz/seed_corpus.py`, each run for 60 seconds with no failure.

## Round 6 changes

Built from the round 6 verified fixes and the record at `3dd4c1a74`. Where the text left a choice, the stricter reading was taken, and each one is listed here.

### What changed

- **Router anycast (V7).** `reserved_anycast` says whether an IPv6 address is the Subnet-Router anycast address (interface identifier, the last 64 bits, all zero; RFC 4291 2.6.1) or an RFC 2526 reserved subnet anycast address (identifier `fdff:ffff:ffff:ff80` to `fdff:ffff:ffff:ffff`, the anycast ID in the low 7 bits). `check_reserved_anycast(address, allow_blocks)` is the helper the decision layer calls at 3.8 step 6, with the allow blocks that hold the target's protocol and port. It gave `address_reserved_anycast` unless one of those blocks was exactly the address's /128. Round 7 (W1) dropped that exception: `check_reserved_anycast(address)` now refuses every router anycast address, and takes no allow blocks.
- **Carrying addresses in `resolutions` (V8).** `check_resolution_address(text, nat64)` reads an address of `resolutions`. Any refusal of the address rules is `resolutions_invalid`, with the inner code in the detail: bad grammar, a non-canonical spelling, a carrying range of the table, a listed NAT64 prefix or an ISATAP identifier. Router anycast addresses are kept.
- **One IPv6 text (V9).** The formatter already wrote RFC 5952 section 4 only, in hex. The docs say so now, and the vectors and a property test (against the standard library, where it writes hex) check it.
- **Room below a name (V10).** `depth_bound(name)` is B = floor((253 - bytes of the name) / 2). In `check_domain_selector`: B = 0 refuses every wildcard form (`selector_form_not_allowed` at `/wildcardPolicy`, builders and validator alike). A selector deeper than B is capped by a builder and reported through `CheckedDomainSelector::capped_from` (rewrite `max_depth_capped`): with B = 1, `all_subdomains` becomes `single_level` and drops `maxDepth`; with a larger B, an allow `maxDepth` above B becomes B. The validator refuses such a selector as `not_canonical`, as the record's 3.3.2 says: at `/wildcardPolicy` when a builder would write `single_level`, else at `/maxDepth`.
- **Loose names in `resolutions` (V4).** `parse_resolution_name(text)` gives `ResolutionName::Name` for a 3.3.1 name, `ResolutionName::Loose` (with the 3.3.1 code that refused it) for the matching-only form, and `resolutions_invalid` for anything else. `is_loose_name` is the loose grammar. `ResolutionName::may_match(role)` says which entries a name may match (a loose one: deny, and criticality at or above the default) and `matches(selector)` matches label by label. The decision layer chooses the entries.
- **Allow blocks as a set (V18, canon L1).** `check_allow_blocks(blocks, acknowledged, nat64)` checks all of a grant's allow blocks. The ISATAP test runs on the union of all the blocks, services ignored; the other checks run per block, in order, and a refusal's path is the block's index.
- **Raising criticality prefixes (V18, canon L2).** `PrefixRole::Criticality` is split into `CriticalityBelowDefault`, which follows the allow rule, and `CriticalityAtOrAboveDefault`, which follows the deny rule: kept only when every carrying range it overlaps lies strictly inside it.
- **Flags written `true` only (V18, canon L6).** `read_true_flag(member, value)` reads `addressesUnknown` and `sharedAddress`: absent is false, `true` is true, anything else (`false` included) is `wrong_type`.
- **Local time with no offset (V21).** `parse_zoned_bound_input` (window start and end, pause bounds, `delegationMatrix.effectiveFrom`) reads `YYYY-MM-DDTHH:MM:SS` with no offset in the window's zone when it names exactly one instant, and returns it as not canonical, so the builder writes UTC and reports `converted_to_utc`. A repeated or skipped local time stays `time_invalid` with the hint it had. `Zone::map_local_time` gives the mapping (`LocalTimeMapping::Unique`, `Repeated` or `Skipped`). The validator, `validFrom` and `validUntil` are unchanged.
- **Two IANA ranges.** `2001::/23` joins `ietf_protocol` and `100:0:0:1::/64` joins `discard_only`. The table's SHA-256 is now `108e75ee883671b61c5e85bb59fac84b5e7345904433d41b00526714087ad4c8`. Classes nest now (`benchmarking` `2001:2::/48` lies inside `2001::/23`), so `special_class_of` became `special_classes_of`, which lists every class in the record's order.

### Readings taken

1. **`address_reserved_anycast` is a decision reason.** Section 4 lists it in the decision reasons row, so the constant (`codes::REASON_ADDRESS_RESERVED_ANYCAST`) stays outside `codes::ALL`, the refusals. A test checks it against that row.
2. **No anycast exception (replaced in round 7, W1).** Round 6 let an allow block equal to the /128 lift the denial, and read that block after aggregation. Round 7 removed the exception, so this reading no longer applies: a router anycast address is never a target, and no allow block changes that.
3. **The interface identifier is the last 64 bits of every IPv6 address**, whatever its prefix. So `fe80::` and other all-zero identifiers count as router anycast too. IPv4 has no anycast form here.
4. **Every failure of a resolutions address is `resolutions_invalid`**, the spelling rules included (`2001:DB8::1`, a dotted tail), because resolutions must be canonical.
5. **V10 order.** The B = 0 refusal runs right after the policy's role check. `maxDepth` presence and range run on the request before any cap, so an allow `all_subdomains` without `maxDepth` is still `missing_max_depth` when B = 1. Approval is read on the request's own policy, so a capped allow `all_subdomains` still needs `approvalReference`.
6. **V10 validator path.** The validator refuses a capped selector as `not_canonical` (record 3.3.2). The path names the member a builder rewrites: `/wildcardPolicy` when `all_subdomains` would become `single_level` (B = 1, in any role, so an allow entry's `maxDepth` there is not blamed), else `/maxDepth`.
7. **V10 shorthand.** A hard-deny shorthand on a 252- or 253-byte name widens to `name_and_subdomains`, so it is refused (B = 0), never written as `exact_only`.
8. **Loose names are lower case only.** The gateway lowers ASCII case first, and the record already refuses upper-case names in `resolutions`, so an upper-case name is `resolutions_invalid`, never lowered. `xn--` labels in the loose form get no A-label check at all. Text such as `192.0.2.1` passes as a loose name; no domain selector can match it, since selector names refuse a numeric top label.
9. **L1 scope.** Only the ISATAP test reads the union. The forbidden, mapped, carrying, metadata and special-range checks give the same answer on the union and its pieces, except the metadata exact match, which stays per block.
10. **L2 and exact equality.** A deny or raising prefix exactly equal to a carrying range is still refused ("strictly inside"), as the record says.
11. **L6 `false` is refused, not dropped.** Builders and the validator both refuse `false` as `wrong_type`; there is no rewrite for it.
12. **V21 grammar.** Only the exact 19-byte form is read as local time. A fraction with no offset stays `time_invalid`. With `timesAreUtc`, a time with no offset could be UTC without its `Z` or local time, so it is accepted only where the zone's offset is zero, else `time_invalid`. The instant must lie in the grant range and inside the zone data. A copied bound in a sub-grant is a grant time and is never read as local time.
13. **Two entries for `discard_only`.** `100::/64` and `100:0:0:1::/64` stay two entries, as the registry lists them, though they are adjacent.
14. **Nested classes.** An allow block in `2001:2::/48` overlaps `ietf_protocol` and `benchmarking`, so it needs both acknowledged (the existing rule: every class a block overlaps).

### Left for the integrator

- The decision layer calls `check_reserved_anycast(address)` at 3.8 step 6, and `check_resolution_address`, `parse_resolution_name` and `ResolutionName::may_match` when it reads `resolutions`.
- Builders and the validator call `check_allow_blocks` on the whole aggregated allow set, in place of `check_allow_block` per block.
- The entry walker calls `read_true_flag` for `addressesUnknown` and `sharedAddress`.
- The builder turns `CheckedDomainSelector::capped_from` into a `max_depth_capped` rewrite, and keeps the entry's `approvalReference`, `addresses` or `addressesUnknown` when `all_subdomains` becomes `single_level`.

### Tests and vectors

- 135 engagement tests pass (118 before). New unit tests cover each change; new property tests check loose-name matching and the depth bound against slow references, allow-block sets against their union, IPv6 text against the standard library, and local times against a slow reference that finds every instant showing a wall time.
- Vectors: `selectors.json` (long-name depth cases for builders and the validator, `resolutionNames`, `flags`), `addresses.json` (dotted-tail inputs, class lists, `anycast`, `anycastDecisions`, `resolutionAddresses`), `prefixes.json` (both criticality roles, nested ranges, the new ranges, `allowBlockSets`), `time/windows.json` (local times with no offset: accepted, repeated, skipped, with `timesAreUtc`, in UTC, in pauses, past the zone data, copied; three spellings of one start build the same bytes) and `versions.json`. The generators compute the anycast kinds, the depth bound, the loose grammar, the aggregated blocks and the local-time readings (with `zoneinfo` on the pinned zone data); the codes are written by hand, and the ISATAP set expectations are checked with `ipaddress.collapse_addresses`. The time generator needs a Python whose `tzdata` package is 2025b.
- Fuzzing: `engagement_names` (resolution names, the depth bound), `engagement_addresses` (anycast, resolutions, hex-only text), `engagement_prefixes` (both criticality roles, allow-block sets) and `engagement_window` (a local start builds to its one instant) each ran 60 seconds with no failure, after `python -I seed_corpus.py` with the new seeds.

## Grant record

Built in `core/vouch-core/src/engagement/record.rs` and `record/`, behind the `engagement` feature, from the record at `41c0a1de6` (round 7) and the round 7 verified fixes. It covers 3.1 and 3.2 (the typed record and body), 3.3.10 and 3.3.11 (deny and criticality entries, actions and classes, in `record/entries.rs`), 3.4 (canonical form, the `buildGrant` request, list orders, rewrites and the report), 3.5 (the engagement digest), 3.6 (signing and proof checks) and the grant-level limits of 3.9. Chains (3.7), decisions (3.8), the RoE mapper (3.10) and the section 9 bindings are not built.

### What is built

- `build_grant(request)` and `build_grant_text(text)` give `Built { grant, report }` or a `GrantRefusal { code, path, detail, document_id }`. The built grant is validated before it is returned.
- `validate_grant(grant)` and `validate_grant_text(text)` give `ValidatedGrant { grant, engagement_digest }`. The validator refuses anything a builder would change (`not_canonical`), after every member rule.
- `engagement_digest(grant)`: `"u"` and base64url of `0x12 0x20` and SHA-256 of the JCS bytes of the grant without `proof`, after validation.
- `sign_grant(grant, seed, opts)` signs a grant that validates: one `eddsa-jcs-2022` proof, or a proof set when `SignOptions` carries ML-DSA-44 or SLH-DSA keys. The seed is wiped before it returns, on every path. `prepare_signing(grant, method, created)` gives the signing input for a key held elsewhere.
- `verify_grant(grant, keys, now_ns, skew_seconds)` validates and checks the proofs, in the record's order, through `delegation::verify_grant_proof` (made `pub(crate)`). `check_grant_proofs` runs the proof checks alone.
- Typed values: `Grant`, `EngagementBody` and its parts, `Entry`, `Actions`, `Targets`, `Report`, `IssuerKeys`, `SignOptions`; `check_did` and `is_canonical_did` for DIDs; `codes` with every record code, note and rewrite kind.
- Two small visibility changes outside the record: `WildcardPolicy::depths` and `delegation::verify_grant_proof` are `pub(crate)`. No other behaviour of the existing modules changed.

### Round 7 items

- **W1.** The router anycast `/128` exception is gone: `check_reserved_anycast(address)` refuses every router anycast address. (Committed before this layer, with W5.)
- **W2.** Every domain deny entry, and every domain criticality entry at or above the default, carries `addresses` or `addressesUnknown`, exact names included (`missing_entry_addresses`). Criticality below the default refuses both (`entry_addresses_invalid`) and gets the note `criticality_never_effective` when the list has no range entry at all.
- **W5.** `sharedAddress` is `{hosts, tcpPorts}`; `true` is `wrong_type`. The mark is part of an entry's equality, so two otherwise equal entries with different marks are unequal.
- **W6.** The room rule runs on each selector before any merge. At B = 1, `exact_only n` with `single_level n` merges into `name_and_subdomains n`. Vector: allow `all_subdomains example.com` with maxDepth 127 and approval "a", beside 121 and "b", is `duplicate_entry`.
- **W7.** The builder applies (a) and (b) and sorts, then checks `duplicate_entry`, then (c), each naming the first offending entry in canonical order (the later of a pair) by its first input path. The validator runs both checks the same way on the grant's own list. Vectors: canon M2 in its criticality and deny forms.
- **W12.** Copied bounds and `converted_to_utc` for window, pause and `effectiveFrom` bounds come from the time code; the walker passes them through.
- **W13.** Text has no Cc character, no bidirectional control and no White_Space at either end, and is never normalized. Every `approvalReference` is text.
- **W14.** `requireAddressMatch` with no allow domain selector is dropped by the builder (`dropped_redundant`) and refused by the validator (`not_canonical`).
- **W16.** A request may carry `@context`, `type` and `engagementProfile` when each equals what the builder writes; `proof`, `dataVersions` and `window.offsets` are dropped, recomputed and reported. Request pointers start at the request's root. A signed grant given back with `timesAreUtc` builds to itself.
- **W18.** The `root_needs_new_version` detail reads "add credentialStatus to every root, so you can end an old root yourself when you sign a new one", and goes on to the other two paths.

### Readings taken

1. **The rebuild report.** A dropped `proof`, `dataVersions` or `window.offsets` is a `dropped_redundant` rewrite with empty `grantPaths`, and the recomputed members stay in `builderFilled`. The rewrite names the input member; the fill names the grant member.
2. **A rebuild needs `timesAreUtc` outside UTC.** A signed grant's bounds are written `Z`, so under a zone whose offset is not zero, 3.3.12 refuses them (`time_offset_mismatch`) unless the request says `"timesAreUtc": true`. The record does not say so; the code follows 3.3.12 as written.
3. **A split block reads as written.** U2's canonical block `10.20.2.0/23` lies inside its OT deny entry. Built from the client's `/16` it stays; given back as a request, it is an allow selector as written, and `allow_inside_deny` refuses it. The builder cannot tell a split block from a written one, so the stricter reading holds, and 3.4's "a client can rebuild a root from its signed grant" does not hold for such a grant.
4. **`validFrom` and `validUntil` written with an offset** are reported `converted_to_utc` too. The record named only window, pause and `effectiveFrom` bounds.
5. **Depth.** A record nests at most 32 levels in every build, given as text or as a value (`too_deep`), stricter than the std build's own limits.
6. **Proof shape.** The validator reads `proof` as one object, or a list of 1 to 8 objects, whose members are strings or lists of strings.
7. **Caps the record does not list.** `sharedAddress.hosts` at most 256; overlapping pairs in the report at most 65,536 (`list_too_long` beyond); each pointer in a pointer list at most 1,024 bytes; `credentialStatus` at most 8 entries.
8. **Integers.** An integer outside its range with no code of its own is `wrong_type`. A fraction, an exponent and `-0` in an integer member are `wrong_type`. `cloudMetadata` of 0 or below is `data_version_invalid`.
9. **Missing members with no code of their own.** A selector without `kind` is `kind_not_in_profile`, without `name` `host_empty`, without `wildcardPolicy` `missing_wildcard_policy`, without `prefix` `prefix_invalid`. An entry without `target` is `wrong_type`; without `reason`, or a contact without `contact`, `text_invalid`; without `criticality`, `criticality_unknown`. A missing inner class list is `missing_action_classes`. A missing level of `timeoutBehavior` in a grant is `missing_timeout_behavior`.
10. **Contacts.** Identical contacts merge (`merged_duplicate_contact`); in a grant a repeat is `duplicate_entry`.
11. **Equal-entry rewrites.** An identical entry is `dropped_duplicate`. Distinct sources that build one entry are `merged`, or `absorbed` when one source already equals the canonical block. A change of spelling alone is not reported.
12. **`allow_inside_deny`** is checked against the canonical deny list, using the allow selectors as written (a capped domain selector in its written form).
13. **Proof keys.** A pinned post-quantum key makes its suite required. A `did:key` issuer with a different pinned Ed25519 key is `key_mismatch`. A `did:web` or other issuer with no pinned Ed25519 key is `key_unavailable` at `/issuer`, and so is a post-quantum proof without its pinned key. When 3.7 is built, `verifyChain` reports an issuer with no pinned keys as `issuer_keys_unpinned` before it reaches this check.
14. **Signing options.** `created` must be a canonical grant time (the time code's refusal at `/proof/created`); a `verificationMethod` that is not a DID URL of the issuer is `proof_method_not_issuer`.
15. **No `index` in a refusal**, because chains are not built.
16. **SE-009 titles.** The report quotes the group titles; `control_system` and `pii_phi_datastore` carried their titles without examples (fixed in round 8, X20).

### Tests, vectors and fuzzing

- Unit tests in `record/tests.rs` cover every rule and code above, U1, U2 and U5, the request members, the validator's `not_canonical` cases, DIDs, text, IDs, tokens, digests, integers, data versions, `credentialStatus`, targets, the room rule, equal entries, actions, authorization, escalation, the digest, proofs and signing.
- Property tests in `record/props.rs`, with fixed seeds: build then validate accepts; a rebuild changes nothing (or is `allow_inside_deny`, reading 3); equivalent requests (shuffled lists, case, repeats) give the same bytes and digest.
- `test-vectors/engagement-grant/grants.json`, written by `scripts/gen_engagement_grant_vectors.py`: builds (U1, U2, U5, W14, the W16 rebuild), equivalent requests, refusals by stage and signed grants. Every grant is written by hand from the record; digests, the UTC bounds, U2's split blocks, did:key identifiers and `eddsa-jcs-2022` proofs are computed by the script with Python's standard library and the `cryptography` package. The core builds, refuses, digests, verifies and signs every case byte for byte.
- Fuzzing: `engagement_grant_reader` and `engagement_build_grant`, seeded from `grants.json`, each ran 60 seconds with no failure.

### Round 8 items (record layer)

Built from the round 8 verified fixes (Part 3), for the record format, the entry rules and the value rules. The time items (X5, X12, X13) are built on another branch; this layer keeps its own `window.offsets` strip in `record/body.rs` until the two merge. The mapper items (X4, X21) wait for the mapper, and X18 for the decision layer.

- **X11 (V1).** `statusMaxAgeSeconds` stands without `credentialStatus`: no `dropped_redundant` in the builder, no `not_canonical` in the validator. It stays required with `credentialStatus`.
- **X1.** `sharedAddress` is `{hosts, tcpPorts, addresses}`. `addresses` is a non-empty list of prefixes, aggregated, at most 64 blocks (`MAX_SHARED_ADDRESSES`), under the entry-address rules of 3.3.4 with the grant's NAT64 prefixes. Missing or empty is `selector_form_not_allowed`. When the entry lists `addresses`, every block of the mark lies inside them, else `selector_form_not_allowed` ("list the shared address in the entry's addresses too"); with `addressesUnknown` there is no such check. `SharedAddress::holds(host, port, address)` now needs the target's address inside the mark's addresses. U1's mark carries `203.0.113.10/32`, and every `selectors.json` mark vector gained the member.
- **X1, left for the decision layer.** 3.8 step 2's fifth condition, the target's address inside the mark's `addresses`, is the decision's to call, through `SharedAddress::holds`.
- **X7.** `addresses::self_acknowledged_class(block)` names `private_use`, `shared_address` or `unique_local` when an allow block lies wholly inside one of that class's blocks. The builder adds the class to `acknowledgedRanges`, and the `special_range_acknowledged` note says the block acknowledged it. A grant missing such a class is `not_canonical` at `targets/acknowledgedRanges`. A partial overlap, and every other class, still needs the client (`special_range_unacknowledged`). `check_allow_blocks` itself is unchanged.
- **X8.** A request with no IPv6 allow block and no allow domain selector, and no `nat64Prefixes`, gets `"none"`, listed in `builderFilled`. The validator is unchanged.
- **X9.** A request with no `timeoutBehavior`, or `{}`, gets `deny` at every level, listed in `builderFilled`. A grant without it is still `missing_timeout_behavior`.
- **X10.** `delegationMatrix.effectiveFrom` is read like `validFrom`: any offset up to 14:00, no zone check, `converted_to_utc` when the text changes, and its local reading in `localTimes`.
- **X14.** `root_needs_new_version` also fires when the request carries `proof`, with the detail "this came from a signed root: if it replaces that root, give it a new id, a higher roeVersion and its own credentialStatus entry, then end the old entry".
- **X15.** The same target was already the selector's kind, name, policy and `maxDepth`, or the prefix, without the mark or the addresses; vectors added (two marks on one name, `addresses` beside `addressesUnknown`, an identical entry dropped first).
- **X16.** The mark's hosts and ports already had their canonical forms and caps. New: a host the entry itself matches is `selector_form_not_allowed` at `.../sharedAddress/hosts/<i>` ("the entry always denies this host; remove it, or deny a narrower name").
- **X17.** A reference on only one same-shape selector was already `duplicate_entry`, and the wildcard checks already read the selector as written (round 6 reading 5); vectors added.
- **X19.** Vectors for `roeVersion: 0`, `perTargetRps: 0` and `backoffOnErrorRatePercent: 101` (`wrong_type`), and for nine `credentialStatus` entries (`list_too_long`, the cap of 8 that 3.9 now lists). `requireAddressMatch: false` (`wrong_type`) and a `+05:30` `validFrom` (`converted_to_utc`, in U5) were already vectors.
- **Generators.** `scripts/` is outside the CI `ruff format` paths, and the engagement generators there were never ruff-formatted; `ruff check` passes on both changed ones.
- **X20.** `SE009_GROUPS` quotes `Control systems (SCADA, industrial control systems)` and `PII/PHI datastores (customer data warehouses, health information systems)`.
- **X22, detail texts in this layer.** Rule (c)'s deny detail says "give one entry its own reason, or list the exact name's addresses in the wider entry before writing them as one". The `missing_entry_addresses` detail says the list holds every address the asset answers at, both families and every edge. `criticality_unknown` already named the four levels.

### Round 8 checks

- `cargo test --features engagement --lib engagement::`: 188 passed (record: 4 new unit tests and 27 new grant vectors; names: the mark test rewritten, every `selectors.json` mark case given `addresses`, and new mark cases).
- `cargo fmt --check` on the core and fuzz crates: clean. `cargo clippy --features engagement --lib --tests`: no findings in `src/engagement` (run with `-A clippy::approx_constant` because of the existing deny-level finding in `src/session_voucher.rs`). The `no_std` build: clean.
- Fuzzing, 60 s each from refreshed seeds (33 and 62): `engagement_grant_reader` 429,326 runs, `engagement_build_grant` 383,469 runs, no failure.

### Round 8 readings taken

1. **X8 and X9 report through `builderFilled` only**, as the verified text says. No new note code: section 4's notes row has none for them.
2. **X7's report.** When the request had no `acknowledgedRanges`, the member is listed in `builderFilled`. When the request had the member without the class, the class is added and the note says so; there is no rewrite.
3. **X1's inside rule** names the mark's `addresses` member, not one index, because the blocks are aggregated before the check. The carrying check names the first input of the offending block.
4. **The mark's aggregation** is reported as `merged` at `.../sharedAddress/addresses`; a change of spelling alone is not reported.
5. **X16's dead host** is checked against the entry's own selector as read (name, policy and `maxDepth`), with the mark's hosts in their canonical lower-case form. The first such host, in canonical order, is the one named.
6. **X10.** A local time with no offset in `effectiveFrom` is now `time_invalid`, as it is for `validFrom`.
7. **X14 with no status entry.** A request that carries `proof` and builds a root with no `credentialStatus` gets one note whose detail holds both sentences.
8. **Earlier readings now settled by the record.** Reading 3 above (a split block reads as written) is X14's V3, and reading 7's `credentialStatus` cap is X19's V4. Reading 16 is fixed by X20.
## Time, round 8

Built from the round 8 verified fix list (X5, X12, X13 and the time items of X19) and the record at `41c0a1de6`. Only the time rules changed: `time.rs`, `time/`, the time vectors and their generator.

### What changed

- **Caps count the stored form (X13).** `weekly` holds at most 1024 arcs after merging. The builder refuses more with `list_too_long` at the weekly path, and the detail gives the count. The cap on the raw `weekly` list and on a shorthand's `days` is gone, so 1025 identical items, or 1025 days, merge and build. The validator gets the same check through `parse_weekly`. For pauses, the builder counts the merged list (`list_too_long` at `/window/pauses`), so 1025 identical pauses build as one. `validate_window` still counts the list as written, which is already merged. A raw list is bounded only by the 1 MiB text limit, so the weekly bit set now marks a whole 64-bit word at a time: a megabyte of week-long arcs, or a megabyte of days, reads in well under a second in a debug build. The `merged` report for pauses is built in one pass instead of one pass per merged pause.
- **`offsets` in a request (X12).** `build_window` accepts `window.offsets` in a request, drops it unread whatever its value, and reports `dropped_redundant` with `inputPaths` `[<input base>/offsets]` and empty `grantPaths`. It then writes the schedule it computes, as before, and lists it in `builderFilled`. This holds in `UTC` too, where the grant gets no schedule.
- **The current opening (X5).** `opening(grant, t, run_started_at)` gives the longest half-open span `[from, until)` that holds `t` in which one grant allows action, or `None` when it does not. "Allows" is the time step with no skew and without the run rules: inside validity and the window, inside the weekly hours read through the grant's own recorded schedule, and outside every pause. So `None` comes exactly when `check_time(grant, t, 0, None)` gives a reason. The span is a set of instants, never a list of arcs, so the Monday 00:00 split is never an edge, and a repeated hour gives two openings when the hour between them is outside. With a run start and `maxRunMinutes`, `until` is cut at the run start plus `maxRunMinutes`. The function walks out from `t` one stretch of the schedule at a time; inside a stretch the offset is fixed, so the run of weekly hours comes straight from the arcs. It reads no clock and builds under `no_std`.
- **Writing an instant.** `format_target_time` writes nanoseconds as a target time with `Z`, with a fraction only when the instant has one. The decision layer will use it for `from` and `until`.
- **Local readings with seconds (X19, canon L7).** No code change: `Zone::local_reading` already printed an offset that is not whole minutes with seconds. The generator now does the same, and a vector pins it.

### Readings taken

1. **One grant, then intersect.** The function takes one grant, as the lead's brief asks. A chain's opening is the latest `from` and the earliest `until` of its grants' openings, and `None` when any grant gives `None`. That intersection is exactly the chain's longest span: each grant's span holds the chain's, and the intersection is itself a span around `t` that every grant allows. The verified list's form (`opening(grants: &[GrantTimes], ...)`) is one line on top, for the decision layer.
2. **A run already at its limit has no opening.** When the run start plus `maxRunMinutes` is at or before `t`, no span that holds `t` can end by the run limit, so the answer is `None`. X5's text gives `null` only when the time step without the run rules refuses `t`, and does not cover this case. The record needs one sentence: "With `runStartedAt`, the opening is null when the run is already at or past its limit."
3. **The run start only cuts `until`.** A run start after `t`, or before the grant's start, is not checked here; `check_time` judges the run. Without `maxRunMinutes` the run start changes nothing.
4. **The fraction is written without trailing zeros.** `2027-04-12T02:00:00.25Z` plus 90 minutes is written `2027-04-12T03:30:00.25Z`. X5 says only that a fraction appears when the run start had one; this is the shortest form. Every other edge is a whole second.
5. **No local reading means outside the hours.** An instant whose local time would leave year 0001 to 9999 is never inside the weekly hours, as in the time step (`time_invalid` there).
6. **Which code first in the validator.** A written `weekly` list whose arcs merge to more than 1024 is `list_too_long`; one that merges to 1024 or fewer but is written another way is `not_canonical`. A `pauses` list longer than 1024 is `list_too_long` before any other check, as before.
7. **The dropped `offsets` is not read at all.** Its value is not type-checked, and a nested value is bounded only by the window's own depth guard.
8. **Validity readings past the zone data (X19, canon L7).** A validity bound past the zone data's last instant (`9999-12-30T22:00:00Z` outside `UTC`) has no reading and is left out of `localTimes`, like a reading outside 0001 to 9999. The record sentence names only the second case; it should name both.
9. **X19 canon L5 and L6 live in the record layer.** The `converted_to_utc` rewrite for `validFrom` and `validUntil` is written by the record layer from `parse_validity_input`'s `canonical` flag; the time vectors now pin that flag for each bound. Reading a supplied `start`, `end` or whole `pauses` list equal to the parent's as copied is the sub-grant builder's choice of `copied`; `WindowBuild::copied` documents it, and there is no time-level vector for it.

### Left for the integrator

- `record/body.rs` strips `window.offsets` before it calls `build_window` (round 8 X12 says to remove that strip). The record builder owns that file. Until the strip goes, `build_window` never sees the member and the report is the same.
- The decision layer's `timeEdges` verifies first, calls `opening` for each grant of the chain, intersects, and writes both edges with `format_target_time`.
- The `engagement_window` fuzz target could call `opening` and check it against `check_time` at both edges. Fuzz targets were outside this change.

### Tests and vectors

- 144 engagement tests pass (135 before). New unit tests: the canonical weekly cap (147 shorthand items, 1029 arcs, refused; 1024 accepted; 1025 identical items and 1025 days build), the merged pause cap (1025 identical pauses build as one, 1025 apart refused in the builder and the validator), `offsets` in a request with any value, four opening tests (the London fall-back, an opening across an offset change, the Monday split with the run cut, pause and window edges), and instant formatting. A new property test checks, over random grants in seven zones, that each opening agrees with the time step and with the slow reference at both edges and both neighbours, that a run from `from` to the last instant breaks no rule, and that a run start only cuts `until`. Flipped: `pauses_merge_and_refuse` (1025 identical pauses now build) and `window_needs_a_zone_and_bounds` (`offsets` is no longer `unknown_member`).
- Vectors: new `time/openings.json` (32 checks: the London fall-back on 2027-10-31 with openings `00:30Z` to `01:00Z` and `01:30Z` to `02:00Z` and nothing between, the repeated hour inside one arc, the 2027-03-28 spring change, the Monday split in New York with the `maxRunMinutes` cut and a run start with a fraction, a window start and a pause end as `from`, and a grant with no weekly hours). The generator finds each opening by walking one second at a time from the target's time, reading local time through the window's recorded offsets, and checks that `tzdata` 2025b gives the same schedule for every window there as the pinned 2026f. `time/weekly.json` gains the 147-item shorthand (`list_too_long` at `/window/weekly`, builder and validator) and a 1025-day shorthand that builds. `time/windows.json`: `offsets_in_request` flips to a built window with the `dropped_redundant` rewrite, plus `offsets_in_request_any_value`, `offsets_in_request_utc`, `validity_in_local_mean_time` (New York's `-04:56:02` at a 1883 `validFrom`, no refusal), `validity_past_zone_data` and `z8_copied_pauses_cut_without_rewrite`. `time/grant-times.json`: each accepted validity case lists the bounds a builder converts, with `validFrom` written `+05:30` and `+00:00`. The 1025 identical pauses stay a unit test, not a vector, because written out they would add about 175 KB to `windows.json`.
- Fuzzing: the five time targets build on nightly. `engagement_weekly` and `engagement_window` each ran 60 seconds with no failure.

## Round 9

Built from the round 9 verified fix list, with every pick the lead accepted, on `engagement-r9` from `389690624`. This round built the parts marked time rules, value rules and record format. The record's own round 9 text is written on another branch.

### What changed

- **R9-1, the opening with skew.** `opening(grant, t, run_started_at, skew_seconds)` takes the skew the time step uses (`effective_skew_seconds`: the larger of the target's `clockSkewSeconds` and the window's `minClockSkewSeconds`). `until` is the unskewed edge, after the run cap, moved `skew_seconds` earlier. `from` does not move. The answer is `None` when `until` is then at or before `t`, and for a skew outside 0 to 120. So `check_time` with that skew refuses at `until`, and allows the last whole second before it when that second is at least the skew after `from`.
- **R9-2, `roeWaived`.** The validator accepts only `/credential_policy`, `/targets/api` and `/targets/cloud`, and only with `roeDigest`. Any other path is `roe_waiver_invalid` at that entry; a list with no `roeDigest` is `roe_waiver_invalid` at `.../authorization/roeWaived`. This runs after `pointer_list`'s own checks (form, repeats, order).
- **R9-4, `missing_member`.** An absent required member of a list entry or nested object is `missing_member` at its own path: a contact's `role` or `contact`, an approver's `name` or `contact`, a criticality entry's `criticality`, an entry's `target` (deny and criticality), a deny entry's `reason`, a selector's `kind`, a domain selector's `name`, an `ipRange` selector's `prefix` (in entries and in `targets.assets`), a service's `protocol`, a pause's `start` or `end`, and a weekly item's `from`, `until`, `days`, `start` or `end`. The code lives in the value rules' code list (`names::codes::MISSING_MEMBER`), which the record and the time rules share. A present but bad value keeps its own code; a contact role other than the three is still `contact_role_unknown`.
- **R9-5, `nat64Prefixes`.** Required again in every request. The round 8 fill for IPv4-only requests is gone.
- **R9-6, timeouts.** A request with no `timeoutBehavior`, with `{}`, or with a missing level gets `pause_and_escalate` there, listed in `builderFilled`. The validator still refuses a grant with a missing level.
- **R9-7, shorthand `24:00`.** A shorthand `end` of `24:00` is the end of that day: `{"days": ["mon"], "start": "09:00", "end": "24:00"}` builds `mon 09:00` to `tue 00:00`. `24:00` as a `start` is still `weekly_invalid`, and so is `24:01`. The arc form is unchanged.
- **R9-8, local times outside the window.** A `validFrom`, `validUntil` or `delegationMatrix.effectiveFrom` written with no offset is read in `window.timeZone` under the window bounds' one-instant rule, written in UTC and reported as `converted_to_utc`. A repeated or skipped time is `time_invalid`, with both offsets or the skip in the detail. With `timesAreUtc` it is accepted only where the zone's offset is zero. An explicit offset is read as before, with no zone check. The walk order:
  - Each validity bound's grammar is checked at the top, where it sits. When neither bound is local, both are read and the inversion is checked there, as before.
  - When either bound is local, the builder reads the window's zone (`time::read_window_zone`, which gives the refusals `build_window` would give first), then both bounds in that zone and the inversion, then the window's own bounds.
  - `effectiveFrom` is checked inside `authorization` in both stages: fully by the validator, and by a builder for any text with an offset. Only a builder's no-offset `effectiveFrom` waits for the zone; it is read right after the window. So with no window a fractional `effectiveFrom` is now `time_fraction_not_allowed`, where it was `missing_window`.
- **R9-12, `names_without_address_match`.** A builder's report notes a grant that has both allow prefixes and allow domain selectors without `requireAddressMatch`. The detail says the name selectors reach every host they match, wherever it is, and that `requireAddressMatch` limits names to the allowed prefixes. Never a refusal; no grant byte changes.
- **R9-15.** The time rules' labels and doc comments no longer describe `effectiveFrom` as a zoned bound: the `zonedBounds` vectors and their unit test use `/window/start`, and the descriptions say so.
- **R9-16.** When a builder refuses an aggregated allow block as `special_range_unacknowledged`, and the block is not one block as written, the detail adds which written blocks formed it and which class to acknowledge: "the written blocks 10.0.0.0/8 and 11.0.0.0/8 form 10.0.0.0/7, and acknowledging private_use builds it". A block written as it is keeps the old detail.

### Readings taken

1. **`parse_validity_input` keeps its signature.** The verified list has it take the window's zone. The `engagement_grant_time` fuzz target calls it with four arguments, and the fuzz targets were outside this change. So it stays zone-free (a local time is `time_invalid` there), and the zone-aware reads are new functions: `parse_validity_in_zone`, `parse_grant_time_in_zone`, `is_local_time_text` and `read_window_zone`. For the same reason `WindowBuild` gains no field (`engagement_window` builds it as a literal).
2. **Two section 4 codes ahead of the record.** `missing_member` and the note `names_without_address_match` are not yet in section 4 on this branch, and the record was not mine to edit. The tests that check every code against section 4 accept exactly these two through a test-only list, `engagement::PENDING_IN_RECORD`. Empty it once the record's round 9 text lands; the tests then hold the codes to the record again.
3. **A local validity bound waits for the whole inversion check.** When one bound is local, `validity_inverted` is checked after both are read in the zone, not at the top.
4. **A local `effectiveFrom` with no window is `missing_window`.** Only its grammar is checked in place; its reading needs the zone.
5. **`roeWaived` is validator-only.** A builder request still refuses it as `unknown_member`; the mapper writes it.
6. **The R9-12 note** lists the grant paths of every allow domain selector, and appears only in a builder's report.
7. **The R9-16 detail** lists the distinct written prefixes that formed the block, in address order, and the overlapping classes not yet acknowledged. It is added only by a builder.
8. **R9-4's entry row** covers a criticality entry's `target` too, since both lists read entries the same way.

### Not built here

- **Decision layer.** The R9-13 `duplicate_member` vector in `wrappers.json`, the `in-scope.json` SIIT case from R9-5, and `timeEdges` passing the effective skew to `opening` wait for the decision layer.
- **Mapper.** R9-9 (the two RoE shapes), the template's `low_risk` fill from R9-6, the R9-4 RoE rows and the R9-8 rule for `valid_from`, `valid_until` and `effective_from` wait for the mapper (3.10).
- **Bindings.** No binding exposes `opening`, the new codes or the new note yet; they wait for the bindings work.
- **U2's line in `usability.json`** (R9-12) is decision-layer behaviour and waits with it.

### Tests and vectors

- 206 engagement tests pass (197 before). New unit tests: `r9_1_skew_moves_only_until` (a property test: the skewed opening equals the unskewed one with `until` cut, `check_time` refuses at `until` and allows the second before it), `r9_8_time_members_in_the_zone`, `r9_8_window_zone_is_read_first`, `r9_2_roe_waivers_name_three_sections_and_need_the_roe`, `r9_4_an_absent_nested_member_is_missing_member`, `r9_8_local_validity_is_read_in_the_window_zone`, `r9_8_effective_from_is_checked_where_it_sits`, `r9_12_names_without_address_match_is_noted` and `r9_16_the_unacknowledged_detail_names_the_written_blocks`. Flipped: the absent-member cases in seven existing tests, the nat64 fill in `private_blocks_and_translators_round_8_x7_x8`, and the timeout fills in `required_body_members` and `escalation_members`.
- `grants.json`: builds `x7_x8_office_network` (the request writes `nat64Prefixes`; no nat64 `builderFilled`) and `x9_no_timeout_behavior` (`pause_and_escalate` at every level) flipped. New builds: `r9_6_empty_timeout_behavior`, `r9_6_missing_timeout_level`, `r9_8_local_valid_from_london` and `r9_12_names_without_address_match`. 21 new refusals: `r9_5_office_network_without_nat64_prefixes`, three for R9-2, fourteen for R9-4 (one per member, plus a validator case), `r9_8_local_valid_from_repeated` and two for canon L2 (validator and builder). One new signed case, `r9_2_waivers_with_roe_digest`, accepted and reproduced.
- `time/openings.json`: three new groups (`skew_cuts_until`, `utc_end_skew_120`, `target_skew_only`), 41 checks in all; every earlier value is unchanged. `time/weekly.json`: the `24:00` shorthand flips to a build (builder) and `not_canonical` (validator); the absent-member cases flip to `missing_member`; new cases for a whole Sunday, a whole week, a `24:00` start and a `24:01` end. `time/windows.json`: `pause_missing_end` flips to `missing_member`; `zonedBounds` paths are `/window/start`. `time/grant-times.json`: the `validity` group gains `timeZone` and `timesAreUtc` and eleven local cases (London, New York, repeated, skipped, `timesAreUtc`, inverted, a fraction with no offset); the earlier cases keep their values. `services.json`: an absent `protocol` flips to `missing_member`.
- Every value is computed by the generators: the local readings with `zoneinfo` on `tzdata` 2025b, the digests and proofs from the grants. The repeated New York time is checked there to give `05:30Z` and `06:30Z`, and the London reading `18:00:00Z`.

### Round 9 checks

- `cargo fmt --check` in the core and fuzz crates: clean.
- `cargo test --features engagement --lib engagement::`: 206 passed.
- `cargo build --no-default-features --features engagement --lib`: clean.
- `cargo clippy --features engagement --lib --tests -- -A clippy::approx_constant`: no findings in `src/engagement`.
- The time, value, grant and table generators, run again: no diff. The zone-names generator was not rerun: it needs the unpacked IANA 2026f release, which is not on this machine, and none of its inputs or outputs changed this round.
- Fuzzing: all twelve engagement targets build on nightly. From refreshed seeds, `engagement_build_grant` ran 137,654 runs and `engagement_window` 728,347 runs in 30 seconds each, with no failure.

## Round 10

Built from the round 10 verified fix list on `engagement-r10`, from `1074481d5`, then brought up to `engagement-build` at `c489e4b73`, which carries the record's round 10 text. This round built the parts marked value rules, time rules, entry rules and record format. Every new code, note and rewrite kind is named in the record, so `PENDING_IN_RECORD` stays empty.

### What changed

- **R10-3, translator prefixes stay out of every signed block.**
  - The carrying check's exception for strict supersets now covers the built-in table and the ISATAP blocks only. A deny prefix, a raising criticality prefix, an entry's `addresses` block or a mark block that overlaps a listed translator prefix in any way is `address_embeds_ipv4`, with the detail "carve the translator prefix out of this block, and deny or raise the IPv4 addresses behind it". `2000::/3` as a deny prefix is still kept when nothing is listed inside it.
  - A new function, `addresses::carve_translator_prefixes`, gives the smallest set of CIDR blocks that covers an allow block less the listed prefixes it strictly holds. `record/targets.rs` calls it right after aggregation and before the cap, so the cap counts blocks after merging, splitting and carving. A builder writes the pieces, each with the block's services, and reports `translator_prefix_carved` from the selectors that formed the block to the pieces. The validator refuses an uncarved block as `not_canonical`. `2001:db8:a::/48` around `2001:db8:a:64::/96` gives 48 blocks, `/49` to `/96`. An allow block inside or equal to a listed prefix stays `address_embeds_ipv4`.
  - `check_allow_blocks` runs the ISATAP test on the union of the allow blocks and the listed translator prefixes, so a carve never creates an ISATAP refusal. `check_allow_block` (one raw block) is unchanged.
  - A listed prefix equal to `64:ff9b::/96` or `64:ff9b:1::/48` is read, then dropped (`dropped_redundant`). With nothing left the member is written `"none"`. A sub-prefix of the local-use `/48` stays `nat64_prefix_invalid`. The `missing_nat64_prefixes` details say what `"none"` means, and the validator's `not_canonical` detail names a table range when the list holds one.
- **R10-5, `listed_known`.** `read_categories` accepts `listed_known` with no minimum of entries and keeps it as written. The report prints it beside SE-009's words, like the other two values. `deny_category_value_unknown` names the three values and what each states.
- **R10-8, no opening for a run that `inScope` refuses.** `opening` returns `None` when the run start is before `from` or after the asked time, checked after the weekly span and before the run cap. So a run from `14:30Z` across a pause ending `15:30Z`, asked at `16:00Z`, now has no opening, where it had `15:30Z` to `18:30Z`. A run that starts at or after `from` is unchanged.
- **R10-11, a pause partly outside the window is cut.** A request pause runs `pause_inverted`, then the wholly-outside test (a pause that ends at or before the window's start is refused at its `start`, one that starts at or after the window's end at its `end`), then the cut to `[window.start, window.end)`. Each cut pause gets one `cut_to_window` rewrite from its cut bounds to the same bounds of the grant pause it went into. The cut comes before merging. Copied pauses keep 3.4's rule (cut, wholly outside dropped, no rewrite). The validator gives `not_canonical` for a pause partly outside, at its `start` when the start lies outside and otherwise at its `end`, and keeps `pause_outside_window` for one wholly outside.
- **R10-12, two names for one system.** In `earliest_overlaps`, a pair of two domain entries is no longer offered through a shared address block. Name overlaps still count, and so does a domain entry beside an `ipRange` entry on a shared block. Criticality lists share the function. The `shared_address_deny` detail now names each mark block: "hosts api.example.com share 203.0.113.10/32 with this denied name, on TCP port 443".
- **R10-13, `no_host_allowed`.** A builder's report notes a grant with `requireAddressMatch`, an allow domain selector and no allow block, at `.../targets/requireAddressMatch`. Never a refusal.
- **R10-17.** Vectors only; see below.

### Readings taken

1. **The carve rewrite carries no `from` or `to`.** The verified list says the rewrite names the carved prefix, but 3.4 says only `zone_renamed` adds `from` and `to`. I followed the record: one `translator_prefix_carved` per carved block, `inputPaths` the selectors that formed it, `grantPaths` its pieces. The prefix carved is the grant's own `nat64Prefixes`.
2. **Three pieces, not four, overlap ISATAP.** Before this round, the carved `/48` failed the ISATAP test on three of its 48 pieces (a `/82`, a `/72` and a `/71`; the `/71` holds two of the four ISATAP `/96`s of that `/64`). The list says four; the unit test and the vector check three, computed with `ipaddress`.
3. **The `nat64Prefixes` refusal keeps its place.** The member is now read before the carve, because the carve needs it, but a refusal from it is still returned after the allow-set cap, where it came before. The validator's uncarved-block `not_canonical` comes before the cap.
4. **A block written inside a listed prefix and absorbed by a wider allow block** is carved away with the rest of the listed prefix. It is not checked on its own, the same as any absorbed block, and the grant allows less, never more.
5. **R10-17 in U1's own group.** U1's `validUntil` is the window's end, `2027-03-19T21:00:00Z`, and validity is checked first, so at that instant U1's own group gives `outside_validity`, not `outside_window`. U1's group gains `20:59:59Z` (inside) and `21:00:00Z` (`outside_validity`), and a new group, `r10_17_u1_window_end`, keeps U1's window with validity running to `2027-03-20T21:00:00Z`: `20:59:59Z` inside, `21:00:00Z` `outside_window`, and `20:59:59Z` with one second of skew `outside_window`.
6. **A converted pause bound that is cut** still gets its `converted_to_utc` rewrite, pointing at the whole grant pause, as for a merged bound. The `cut_to_window` rewrite says where its value went.

### Not built here

- **R10-1 (decision layer).** A child selector carrying `thirdPartyAuthorization` waits for `checkSubGrant`.
- **R10-2, R10-6, R10-7, R10-10 (amendments).** Later items' text; no item 1 code.
- **R10-4 (decision layer).** The text-form pairs and `wrappers.json` cases wait for the engagement JSON entry.
- **R10-9 (decision layer).** Malformed `timeEdges` inputs as errors wait for the entry; `opening`'s own `None` for a bad skew stays as the inner guard.
- **R10-14 (mapper).** The contact forms, section codes and cloud waiver wait for the mapper.
- **R10-15 and R10-18 (record sentences).** The record's text; no code change here.
- **R10-16 (known limits).** The record's text; the cost of the R10-3 refusals is described there.
- **Decision vectors.** The carved grant asked at `2001:db8:a:64::a14:205` (`address_embeds_ipv4`) is an `in-scope` case and waits for the decision layer. No binding exposes the carve, the new rewrites or the new note yet.

### Tests and vectors

- 211 engagement tests pass (206 before). New unit tests: `r10_3_allow_blocks_are_carved_around_listed_prefixes`, `r10_3_allow_block_carved_in_a_grant`, `r10_5_listed_known_needs_no_entry`, `r10_13_names_only_with_address_match_is_noted` and `r10_12_shared_address_note_names_the_mark_blocks`. The opening property test now checks that a run outside `[from, t]` has no opening, and that with no skew the opening exists exactly when the time step with the same run start allows. Flipped: the listed-prefix role cases and `nat64_prefixes` in `addresses/tests.rs`, the equal-mark case in `shared_address_is_an_object_round_7_w5` (now built, with an equal `ipRange` case still refused), the partly-outside pause in `every_refusal_code_is_reachable`, and the run start after the asked time in `x5_pauses_and_window_bounds_are_edges`.
- `prefixes.json`: the deny `2001:db8::/32` with `2001:db8:64::/96` listed flips to `address_embeds_ipv4`, and `["2001:db8::/32", "64:ff9b::/96"]` flips to `["2001:db8::/32"]` with index 1 dropped. New: `2000::/3` and bypass M2's `/64` in the deny, raising and entry roles over a listed prefix (refused), the table ranges listed alone and together (`"none"`), `64:ff9b:1:5::/96` and `64:ff9b::/64` (`nat64_prefix_invalid`), two entry-address cases, a `nat64Prefixes` member on every `allowBlockSets` case with five new sets (both 48-block carves pass with the prefix listed, the university's fails at `/17` without it, and a block equal to or inside the listed prefix is refused), and a new `carves` section of ten cases whose pieces the generator computes with `ipaddress.address_exclude` and checks give the block back.
- `grants.json`: eight new builds (`r10_3_siit_dc_prefix_carved`, `r10_3_wide_block_carved` with 64 blocks, `r10_3_table_ranges_dropped`, `r10_3_table_range_beside_a_listed_prefix`, two `listed_known` cases, `r10_12_two_names_one_system` and `r10_13_names_only_with_address_match`), one equivalent (the `/48` and its 48 blocks, written in reverse order), thirteen refusals (the uncarved `/48` and a listed table range in the validator; an allow block inside and equal to the listed prefix; a local-use sub-prefix; deny, raising, entry and mark blocks over a listed prefix; another category value; equal names one under the other; an equal name and range sharing a block) and one signed case, the carved grant, accepted and reproduced. No earlier case changed.
- `time/openings.json`: two new groups, `r10_8_run_start_outside_the_opening` (the canon L4 case, a run before the window and one after the time, all null; a run at `from`, at the time and at the window's start, unchanged) and `r10_8_run_across_a_weekly_closure`; 50 checks, every earlier value unchanged. The generator checks that with no skew each case's opening exists exactly when `inScope` with the same run start allows.
- `time/windows.json`: `pause_before_window` and `pause_after_window` flip to cuts, renamed `pause_cut_at_window_start` and `pause_cut_at_window_end`. New: a pause cut at both ends, a cut pause merged with another, pauses wholly before, wholly after and a year early (`pause_outside_window`), and the university's exam block, cut at the window's end. The validator gains three partly-outside cases (`not_canonical`) and two wholly-outside ones. U1's note records its end, `21:00:00Z`, and the generator checks it against winter's `22:00:00Z`.
- `time/decisions.json`: U1's group gains two checks and the new `r10_17_u1_window_end` group four (see reading 5).
- Every value is computed by the generators: the pieces with `ipaddress`, the instants with `zoneinfo`, the digests and proofs from the grants.

### Round 10 checks

- `cargo fmt --check` in the core and fuzz crates: clean.
- `cargo test --features engagement --lib engagement::`: 211 passed, on the branch brought up to `engagement-build`.
- `cargo build --no-default-features --features engagement --lib`: clean.
- `cargo clippy --features engagement --lib --tests -- -A clippy::approx_constant`: no findings in `src/engagement`.
- The time, value, grant and table generators, run again: no diff. The zone-names generator was not rerun, for the same reason as in round 9.
- Fuzzing: all twelve engagement targets build on nightly. From refreshed seeds, `engagement_addresses` ran 2,074,846 runs and `engagement_build_grant` 122,339 runs in 30 seconds each, with no failure.

## Round 11

Built from the round 11 verified fix list on `engagement-r11`, from `c5d463c79`, then brought up to `engagement-build` at `c504e1c18`, which carries the record's round 11 text. This round built the parts marked record format (F11-5, F11-10) and the byte order mark rule of F11-9 for the text entry points that exist (`build_grant_text`, `validate_grant_text`). No new code, note or rewrite kind, so `PENDING_IN_RECORD` stays empty.

### What changed

- **F11-5, the carve comes before the union by services (canon R11-1, R11-2).**
  - A builder now refuses an allow selector, as written, that lies inside or is equal to a listed translator prefix, at its own path (`address_embeds_ipv4`), before any union. It used to be dropped when a wider selector beside it held it. The check is a new function, `addresses::check_written_allow_block`; `carve_translator_prefixes`, `check_allow_block` and `check_allow_blocks` keep their behaviour.
  - Every address outside the listed prefixes gets the union of the services of the selectors that hold it, and each set of services becomes the smallest cover of its addresses. So the `/48` on TCP 443 beside the host `2001:db8:a:64:0:1:0:5` on TCP 22, with `2001:db8:a:64::/96` listed, builds as 79 TCP 443 blocks and the host with both ports, the same bytes as the 48 pieces written out. It was refused, because the cover before the carve held the listed `/96` as one block.
  - The report: one `translator_prefix_carved` per written selector that strictly held a listed prefix, with the grant blocks inside it. `split_by_services` names a selector only when its addresses, after the carve, carry more than one set of services, so carve pieces alone never count. `merged`, `absorbed` and `dropped_duplicate` are read as before.
  - The validator is unchanged: `not_canonical` for a grant block that strictly holds a listed prefix, `address_embeds_ipv4` for one inside or equal to one.
- **F11-10, `customerReference` is text.** `read_body` reads it with the text rule (3.3.16), like `approvalReference`. `"PO 4500012345"` builds and is kept as written; a leading space is `text_invalid`; `""` is now `text_invalid`, where it was `id_invalid`.
- **F11-9, one leading byte order mark.** `read::record_text`, which both text forms use, skips one leading U+FEFF before parsing. The 1 MiB limit counts the text as received, mark included. Two marks are `json_invalid`, with a detail that says to remove one; a mark after white space, between tokens or at the end stays `json_invalid`, as before.

### Readings taken

1. **Aggregate, then carve and drop.** The verified list carves each written selector and then aggregates. The code aggregates the written selectors first, carves each aggregated block that strictly holds a listed prefix, and drops each one inside a listed prefix, which can only come from selectors that strictly hold it. The blocks are the same: an address outside the listed prefixes has the same services either way, and no two blocks left are siblings with the same services, so they are the one smallest cover. This way carves each block once. Carving every written selector first would carve a selector repeated tens of thousands of times in a 1 MiB request once per copy. A property test, `carve_first_model_agrees`, builds 300 requests from a pool of blocks around four sets of listed prefixes and checks the grant, every split and every carve against a plain carve-first model.
2. **A selector that listed prefixes cover whole is refused.** With `2001:db8:a:64::/96` and `2001:db8:a:64:0:1::/96` both listed, a written `2001:db8:a:64::/95` holds both strictly, so the record's words would carve it, and nothing is left. It is refused like a selector inside one listed prefix (`address_embeds_ipv4` at its own path, the detail naming both prefixes), so a written selector never vanishes without a word. The record has no sentence for this yet: "inside or equal to a listed prefix" could become "inside, equal to, or covered whole by listed prefixes".
3. **Merges and absorptions keep their round 10 grant paths.** Each names the grant blocks inside the block it formed, as before, so a host absorbed into a carved `/48` still reads `absorbed` over all 48 pieces. A block the carve took out whole gets no `merged` line: its selectors also meet outside the listed prefix, where the merge is reported.
4. **Round 10's reading 4 is reversed.** A block written inside a listed prefix and beside a wider allow block is now refused at its own path, as R11-2 asks.
5. **One refusal moved earlier.** The written-selector refusal now runs before the allow-set cap and the `acknowledgedRanges` and `requireAddressMatch` checks. Only a request with two faults can see a different first code.
6. **The text vectors live in `grants.json` for now.** The record plans them in `wrappers.json`, which waits for the JSON entry. A new `texts` group checks both text forms; the digest, verify and sign forms take values only, so they have no text form to change yet.

### Not built here

- **F11-1 (decision layer).** `scopeViolation` waits for `in_scope` and its `Decision`, and the planned `in-scope.json` cases with it.
- **F11-3 (decision layer).** The typed method's required `resolutions` list, and no `setResolutions`, wait for the `EngagementScope` wrappers in all eight languages.
- **F11-4 (amendment).** Which named resolver answers for which zone is A16-2's rule for item 16; no item 1 code.
- **F11-7 (decision layer).** `buildSubGrant`'s rule for a supplied pause equal to a parent pause, and its `builderFilled` rule, wait for `build_sub_grant`.
- **F11-8 (mapper).** The codes for other shapes of the `hardDenyCategories` extra, and `roe_unsupported_value` for a contact object with `name` alone, wait for `grant_from_roe`.
- **F11-2, F11-6, F11-11, F11-12.** Record sentences, known limits and amendment lines; the `notCarried` details and E1's extras of F11-12 wait for the mapper.
- **F11-9 in the JSON entry.** `engagement_rules` is not built; it will skip one mark in each text and in the whole request text the same way.

### Tests and vectors

- 216 engagement tests pass (211 before). New: `r11_carve_before_the_union_by_services`, `r11_absorbed_and_merged_reports_read_the_blocks_before_the_carve`, the property test `carve_first_model_agrees` with its share check `carve_picks_build_and_refuse` (166 of 300 picks build, 134 are refused), and `texts_agree`. `record_text_rules` gains the mark cases, including the size limit counting the mark. `text_values` covers `customerReference`, and its old `id_invalid` case is gone from `id_strings_tokens_digests_and_integers`.
- `grants.json`: four builds (canon R11-1's `/96` case, the `/64` case and the `/95` beside the `/48`, each computed in the generator by carving every written block and summarizing each run of ports with `ipaddress`; and `customerReference` `"PO 4500012345"`), two equivalents (each scope and its carved pieces), five refusals (a written block equal to the listed prefix beside its sibling, one inside it beside a wider block, the `/95` that two listed prefixes cover whole, the validator's cover before the carve with the `/96` as a block, and `customerReference` with a leading space), and a new `texts` group: U1's signed grant file and request file with and without one mark (same digest, same grant), two marks, and a mark after white space, between tokens and at the end. The file writes each mark as `\ufeff`. No earlier case changed.
- `prefixes.json`: three carves (the `/48` around a listed `/64`, the `/95` around one `/96` and around both), three allow block sets (R11-1's 80 carved blocks and the `/64` case's 80 pass; the 81 blocks before the carve fail at the `/96`), and a new `writtenAllowBlocks` group of eleven cases for `check_written_allow_block`, computed with `ipaddress`. No earlier case changed.
- Fuzzing: `seed_corpus.py` seeds both grant targets with the `texts` cases. `engagement_grant_reader` now strips one leading mark before its own parse of an accepted text, and accepts `unknown_member` at `authorization.roeDigest`, `roeWaived` or `fromExtras` when it rebuilds a validated grant, as 3.4 says. A 30-second run found that second gap from a seed holding `roeDigest`, which the corpus already had before this round; the gap was in the harness, not the core.

### Round 11 checks

- `cargo fmt --check` in the core and fuzz crates: clean.
- `cargo test -j 2 --features engagement --lib engagement::`: 216 passed, on the branch brought up to `engagement-build`.
- `cargo build -j 2 --no-default-features --features engagement --lib`: clean.
- `cargo clippy -j 2 --features engagement --lib --tests -- -A clippy::approx_constant`: no findings in `src/engagement`.
- The time, value, grant and table generators, run again: no diff beyond the vectors added here. The zone-names generator was not rerun, for the same reason as in round 9.
- Fuzzing: all twelve engagement targets build on nightly. From refreshed seeds, `engagement_build_grant` ran 96,686 runs and `engagement_addresses` 1,951,607 runs in 30 seconds each, with no failure. `engagement_grant_reader`, after the harness fix, ran 124,458 runs in 30 seconds with no failure.

## Round 12

Built from the round 12 verified fix list (Part 3) on `engagement-r12`, from `175b139ff`, then brought up to `engagement-build` at `c2842ef0c`, which carries the record's round 12 text. The record takes F12-11's preferred reading, so a lowering entry is carved like an allow block. No new code or note. One new rewrite kind, `widened_criticality`, which the record names, so `PENDING_IN_RECORD` stays empty.

### What changed

- **F12-6, the size limit counts after the mark (canon L1).** `read::record_text` skips the one leading U+FEFF first and then checks the 1 MiB limit. A host that strips the mark and one that keeps it now get the same answer for the same file.
- **F12-7, signing checks the size (canon L2).** `signGrant` measures the signed grant's JCS form and refuses `too_large` when the proofs take it over 1 MiB, with a detail that says the limit counts the proofs. Both signing entries also refuse an unsigned grant over the limit, as the validator does.
- **F12-8, no invisible character at either end of a text (canon L3).** `is_text` refuses U+00AD, U+180E, U+200B, U+200C, U+200D, U+2060 and U+FEFF as the first or last character (`text_invalid`). Inside a text they are kept as written. The detail names "a character that prints as nothing (such as U+200B, a zero width space)".
- **F12-12, `widened_criticality` (conformance L3).** A criticality shorthand `*.name` at or above the default, read as `name_and_subdomains`, is reported at its target's path. Below the default nothing is reported. `widened_deny` is unchanged.
- **F12-11, lowering entries around a translator prefix (conformance L1, L2).**
  - A criticality `ipRange` below the default that strictly holds a listed translator prefix is carved by the builder, with one `translator_prefix_carved` per written entry, naming the entries inside it. The ISATAP test for these blocks runs on the union of the lowering blocks and the listed prefixes (`addresses::check_lowering_blocks`), so the three ISATAP pieces of a carved `/48` are kept.
  - A lowering entry, as written, inside or equal to a listed prefix, or covered whole by listed prefixes, is `address_embeds_ipv4` at its own path (`addresses::check_written_block`, which `check_written_allow_block` now calls).
  - The validator aggregates the lowering blocks of each level, and refuses one that strictly holds a listed prefix (`not_canonical`, at the first entry inside it). It then runs the carrying-range rule on the union.
  - Criticality prefixes at or above the default, deny prefixes, entry `addresses` and mark `addresses` that overlap a listed prefix stay `address_embeds_ipv4`.
  - Details: a lowering prefix gets its own text ("lowering cannot reach these addresses", and the way out), never the allow block's. An allow or lowering block longer than `/64` that holds an ISATAP block is refused with a detail that names the `/96` and says "write the blocks around it, or the /64 that holds it", with that `/64`. The code is unchanged, so `isatap_blocks_count_for_prefixes_longer_than_64` still passes.
- **F12-9, the report and the validator after aggregation (canon L4, L5).** No change to the blocks. The allow validator's `not_canonical` now names the first grant block inside the aggregated block, as the record says. Before, it named the aggregated block's index, which is a different block when an earlier pair of blocks had merged.
- **F12-14, optional detail (conformance L4).** A text that starts with `ï»¿` (U+00EF U+00BB U+00BF, a UTF-8 mark read as windows-1252) is still `json_invalid` at `""`, now with the detail "this file was read in the wrong encoding; read it as UTF-8".

### Readings taken

1. **The lowering carve is the allow carve, per level.** The builder aggregates each level's blocks, carves each aggregated block once, and keeps the pieces in that level. A property test, `lowering_carve_first_model_agrees`, builds 300 requests with three lowering levels around four sets of listed prefixes and checks the entries, the rebuild and every carve report against a plain carve-first model (79 of 300 picks build, 54 of them carved).
2. **Merges of lowering blocks are read before the carve.** As for allow blocks, `merged` and `absorbed` name every entry the merged block became. `translator_prefix_carved` names every written entry that strictly held a listed prefix, a repeated one included, as it does for allow selectors.
3. **The lowering validator names the prefix.** Its refusals sit at `/assetCriticality/assets/{i}/target/prefix`, where the validator's other prefix refusals for entries sit. The builder's sit at `/target`, as before.
4. **The lowering checks run once the list is read.** In both stages the written-entry check and the union check need every lowering block, so they run after all entries are read. Only a request with two faults can see a different first code.
5. **The ISATAP detail covers a block that strictly holds the `/96`.** A block inside or equal to an ISATAP `/96` holds only ISATAP addresses, so its detail still says to write the IPv4 form. Lowering blocks get the same ISATAP detail as allow blocks, because the way out is the same.
6. **`selectors.json` is unchanged.** Its shorthand cases hold the value rule's own `widenedDeny` flag. `widened_criticality` is a report rewrite, so the new vectors are grant builds, and a unit test checks the flag on `domain_shorthand`.

### Not built here

- **F12-5 (decision layer).** A malformed `runStartedAt` fails at step 1 with the member's time code, step 2 still runs, `criticality` null and `scopeViolation` true; it waits for `in_scope` and the planned `in-scope.json` case.
- **F12-2, F12-3 (name binding).** An SNI and a Host on every name-bound connection, sent upstream, no host for a TLS connection without SNI, and only name-bound connections to shared edges; these are the gateway's rules (A16-4, A16-16, A16-20), and `nameBound` stays an input here.
- **F12-1, F12-14 (resolver rules).** Each step of a name's chain asked of its own zone's resolvers, several resolvers per zone, resolvers per trusted root, a name whose every address was dropped as a failed lookup, and no name dropped to fit the cap; these are A16-1 and A16-2 for item 16, and the core takes `resolutions` as given.
- **F12-4 (the wrappers' UTF-8 boundary).** The C ABI entry `vouch_engagement_rules` answers a request that is not UTF-8 with `json_invalid` at `""` on the normal answer path, and each wrapper encodes strictly, maps a host encoding error to that refusal and takes a record as bytes; it waits for the JSON entry and the eight wrappers, with the planned `wrappers.json` cases.
- **F12-10, F12-13 and the rest of F12-14.** Record sentences, owner questions and docs; no code.

### Tests and vectors

- 222 engagement tests pass (216 before). New: `r12_detail_texts_follow_the_role`, `r12_lowering_blocks_take_the_isatap_test_on_their_union`, `r12_signing_counts_the_proofs_toward_the_limit`, `r12_validator_names_the_first_block_inside_the_aggregated_block`, and the property test `lowering_carve_first_model_agrees` with its share check `lowering_picks_build_and_refuse`. `record_text_rules` now checks the limit after the mark (a mark and exactly 1,048,576 bytes pass the length check; a mark and 1,048,577 bytes are `too_large`, in both text forms) and the `ï»¿` detail. `text_values` gains the seven characters at each end, and keeps them inside a text. `shorthand_strings` checks `widened_criticality`.
- The signing test builds a grant from U1 with deny reasons padded to land 200 bytes under the limit: it builds, validates and prepares, and `signGrant` refuses it (`too_large`); one entry fewer signs and verifies. The proof added 513 bytes here (the fix list measured 514 on U1's grant; a signature's base58 length varies by a byte), so the test allows 510 to 520.
- `grants.json`, no earlier case changed:
  - builds: `r12_criticality_shorthand_widens` (`widened_criticality` at `/assetCriticality/assets/0/target`), `r12_criticality_shorthand_below_the_default` (`single_level`, and no rewrite at that path), `r12_two_49s_around_a_listed_96` (48 blocks; `merged` names all 48, `translator_prefix_carved` the first `/49` and its 47 pieces), and `r12_lowering_entry_carved_around_a_listed_96` (the `non_production` `/48` beside the allowed `/48`, carved into 48 entries, the three ISATAP pieces kept);
  - equivalents: `r12_two_49s_or_the_48_blocks` and `r12_lowering_entry_or_its_48_pieces`;
  - refusals: `r12_customer_reference_starts_with_zero_width_space` (`text_invalid`), `r12_validate_sibling_96s_beside_a_listed_96` (`not_canonical` at `targets/assets/0`), `r12_validate_uncarved_lowering_48` (`not_canonical` at `assetCriticality/assets/0/target/prefix`), `r12_lowering_entry_equal_to_a_listed_prefix` and `r12_raising_entry_around_a_listed_96` (both `address_embeds_ipv4` at `assetCriticality/assets/0/target`).
  - A build case may now give a rewrite's `grantPaths`, and `noRewriteAt`, paths no rewrite may name. The file writes the zero width space as `\u200b`.

### Round 12 checks

- `cargo fmt --check` in the core and fuzz crates: clean.
- `cargo test -j 2 --features engagement --lib engagement::`: 222 passed, on the branch brought up to `engagement-build`.
- `cargo build -j 2 --no-default-features --features engagement --lib`: clean.
- `cargo clippy -j 2 --features engagement --lib --tests -- -A clippy::approx_constant`: no findings in `src/engagement`.
- The time, value, grant and table generators, run again: no diff beyond the vectors added here. The zone-names generator was not rerun, for the same reason as in round 9. `ruff format` and `ruff check` are clean on the grant generator.
- Fuzzing: all twelve engagement targets build on nightly. From refreshed seeds, `engagement_build_grant` ran 95,777 runs, `engagement_addresses` 2,049,048 runs and `engagement_grant_reader` 94,624 runs in 30 seconds each, with no failure.

## Round 13

Built from the round 13 verified fix list (Part 3) on `engagement-r13`, brought up to `engagement-build` at `dd0df5b0b`, which carries the record's round 13 text. The codes are the record's: `deny_category_mismatch` for a contradicted `none_in_scope`, `list_too_long` for 129 or more status list credentials and `too_large` for more than 16 MiB of them. No new code, note or rewrite kind, so `PENDING_IN_RECORD` stays empty.

### What changed

- **F13-6, every character that prints as nothing (bypass L3, canon L2).** `is_text` refuses a text that starts or ends with any Default_Ignorable_Code_Point (`text_invalid`). The 17 ranges (4174 code points) sit in `record/ignorable.rs`, a pinned table written by `scripts/gen_engagement_tables.py` from `DerivedCoreProperties.txt` of Unicode 15.1.0, the version the separators use. The generator checks the file's SHA-256 and header, merges its ranges and stops unless they equal the pinned list; `versions.json` records the table, its source and both digests under `defaultIgnorable`. `read::is_default_ignorable` searches the sorted ranges. Inside a text the characters are kept as written, so an emoji with its variation selector inside a text still passes. The detail names the character (`U+FE0F`), and says when it is a variation selector or a flag's tag character.
- **F13-3, each record on its own (canon M1).** The 1 MiB limit is per record, after the whole request is parsed.
  - `buildGrant` given as a value now measures the request's JCS form first (`too_large` at `""`, the detail saying a value is measured as its JCS form). A request given as text is measured as written, after one mark, as in round 12.
  - `check_grant_proofs` measures the grant, as `validateGrant` and the signing entries already do.
  - `check_status_lists_size`: at most 128 credentials (`list_too_long` at `""`), each at most 1 MiB as its JCS form (`too_large` at the credential's key), at most 16 MiB together (`too_large` at `""`). The JSON entry calls it in stage 4.
  - `MAX_REQUEST_TEXT_BYTES` (512 MiB) is the guard before parsing, for the JSON entry. There is no 1 MiB limit on a whole request.
- **F13-7, a bare criticality name at or above the default (bypass L4).** The shorthand reads it as `name_and_subdomains` and reports `widened_criticality`, as `*.name` already was. Below the default a bare name stays `exact_only` and nothing is reported.
- **F13-8, reporting order (canon L3).** No code change: the lowering test already runs on the whole list before the cap and the order. A vector pins it.
- **F13-9, a contradicted `none_in_scope` (conformance L7).** The root builder refuses `none_in_scope` for a key that a deny entry carries when an allow selector reaches the entry (`deny_category_mismatch` at `/credentialSubject/engagement/hardDenyCategories/<key>`). Reach is a name the allow set matches (an allow domain selector at or above the entry's name, or below it, by `domains_overlap`), or an allow block that overlaps the entry's prefix or its `addresses`. The detail names the entry by its request path and the allow selector or block that reaches it, and says to write `listed` or `listed_known`. The validator does not check it.
- **F13-10, details and one note.**
  - `root_needs_new_version` is on every root. Its detail starts with the A16-24 sentence; without `credentialStatus` it adds "add credentialStatus, so you can end an old root yourself"; from a signed root it adds the signed-root text.
  - `equal_entries_overlap` in a deny list: a domain entry with `addresses` beside an equal `ipRange` entry gets "the domain entry's addresses already deny these addresses; remove the ipRange entry, or give it its own reason". Criticality entries keep "write them as one entry".
  - A record text over 1 MiB: the detail says it is counted as written, indentation included, and to store grants without indentation, as the core writes them, or pass the record as a value.
  - Time zones: an unknown name's detail says the zone names of an operating system's own settings, such as Eastern Standard Time, are not accepted, and gives IANA examples. `Etc/UTC`, `GMT` and the other UTC names say "this is UTC all year, so write UTC; for UK local time write Europe/London".
- **F13-11.** `MAX_SHARED_HOSTS` is 4096. The `missing_entry_addresses` detail says how to write a name whose addresses are known only in part.

### Readings taken

1. **A text gets no JCS measure.** `build_grant_text` and `validate_grant_text` measure the text as written, after one mark (round 12, F12-6). Only a value is measured as its JCS form, so a request text with indentation can be `too_large` where the same request as a value is not. The record says so.
2. **Reach uses the canonical allow set.** The builder reads the allow selectors after merging and carving, which is the set the validator and decisions use. A name reached only by a selector the builder dropped is not reached.
3. **The first key and the first entry are reported.** Keys are read in key order, and for each the first reached entry in canonical order that carries it is named. One refusal per request, as everywhere else.
4. **A status list credential over 1 MiB is named by its key.** The record names the item by its key in the path for `statusListsText`; the value form does the same.
5. **The Cyrillic size grant keeps U1's entries.** It is U1's grant with 1200 more domain deny entries, each `addressesUnknown` with no category and a 200-letter Cyrillic reason, so the statement of U1 stays true. Its JCS form is 640,079 bytes (the fix list measured 639,557 on a grant without U1's two entries).
6. **`selectors.json` has one case changed.** Its case `db.example.com` under `criticalityAtOrAboveDefault` now gives `name_and_subdomains` with `widenedCriticality`, as F13-7 says, though the fix list said no existing vector changes; a new case `criticalityBelowDefault` keeps `exact_only`.
7. **The tables generator needs Unicode 15.1.0.** It stops when Python's `unicodedata` is another version, because both pinned tables are tied to that version.

### Not built here

- **F13-1 (decision layer, gateway).** The `in-scope` vector (a `udp` target with `host` `staging.example.com` at `203.0.113.10` under the M1 grant: deny, `asset_not_allowed`, `scopeViolation` true) waits for `in_scope`. QUIC, DTLS, STARTTLS and ECH are the gateway's rules (A16-16).
- **F13-2 (decision layer, wrappers).** A target string that is not valid Unicode is refused by the wrapper with `json_invalid`, and the gateway counts it as a step 1 failure; the Go `"\xff.example.com"` case waits for the wrappers and `wrappers.json`.
- **F13-3 (JSON entry).** The 512 MiB guard before parsing, per-record limits on each member and `statusLists`/`statusListsText` through `check_status_lists_size` wait for `engagement_rules`.
- **F13-4 (wrappers' decoders).** Strict UTF-8 that keeps every mark, in all eight languages, with the one-mark and two-mark bytes cases.
- **F13-5 (JNA).** `byte[]` from a reporting encoder and answers read with `getString(0, "UTF-8")`, in `Vouch.java` and `VouchEngagement.java`.
- **F13-9 (sub-grant and RoE routes).** The sub-grant case (a sub-grant that adds such an entry, accepted) waits for `buildSubGrant`; `grantFromRoe` takes the same check when it is built.
- **F13-10 (UTF-16 and UTF-32 detail).** The detail for bytes that start with a UTF-16 or UTF-32 mark sits in the C ABI and the wrappers that decode.
- **F13-11 (RoE mapper).** Empty RoE lists and `null` cells wait for `grantFromRoe`.
- **F13-12.** Record sections 14 and 15; no code.

### Tests and vectors

- 230 engagement tests pass (222 before). New: `r13_ignorable_table_is_pinned`, `r13_contradicted_none_in_scope`, `r13_reach_by_names_and_blocks`, `r13_records_are_measured_one_by_one`, `r13_status_lists_caps`, `r13_shared_hosts_and_partly_known_addresses`, `r13_zone_details_help` and the vector runner `sizes_agree`. `text_values` refuses `"\u{3164}"`, `"x\u{FE0F}"`, `"\u{034F}x"` and `"x\u{E007F}"`. `shorthand_strings` checks a bare name above and below the default.
- One unit test changed its answer, as the record now says: `credential_status_rules` expects `root_needs_new_version` on a root with a status entry, without the advice to add `credentialStatus`.
- `grants.json`, no earlier case changed:
  - builds: `r13_7_bare_criticality_name_widens`, `r13_9_reached_entry_stated_listed`, `r13_9_reached_entry_stated_listed_known`, `r13_9_unreached_entry_none_in_scope` and `r13_11_partly_known_addresses`;
  - refusals: `r13_6_hangul_filler_as_escalation_contact`, `r13_6_reason_ends_with_a_variation_selector`, `r13_6_customer_reference_starts_with_a_grapheme_joiner` (each `text_invalid`), `r13_8_lowering_test_before_the_order` (`not_canonical` at `/credentialSubject/engagement/assetCriticality/assets/3/target/prefix`), `r13_9_reached_entry_stated_none_in_scope` (`deny_category_mismatch` at `/credentialSubject/engagement/hardDenyCategories/pii_phi_datastore`) and `r13_11_mark_with_4097_hosts` (`list_too_long`);
  - signed: `r13_9_validator_accepts_reached_none_in_scope`, the grant `buildGrant` refuses, signed, valid and verified.
  - The file writes U+3164, U+FE0F and U+034F as escapes, as it does the mark and the zero width space.
- `sizes.json`, new: the Cyrillic grant (640,079 bytes in JCS form) and its identity sub-grant, both stored expanded on one line each; Python's `validateGrant` request text for the grant (over 1 MiB); the `checkChain` request's JCS size (1,280,265 bytes); the grant as text after 420,000 spaces (`too_large` at `""`); 129 status list credentials (`list_too_long`). Until the chain layer is built, the runner checks each grant, the sub-grant's link to the root and the request's size.
- `selectors.json`: one case changed and one added (reading 6).
- `versions.json`: the `defaultIgnorable` entry.
- The fuzz target `engagement_grant_reader` now lets the builder refuse `deny_category_mismatch` on a grant the validator accepts, beside `allow_inside_deny` and `third_party_unapproved`. Its first run from the refreshed seeds stopped on the new signed vector, which is that case.

### Round 13 checks

- `cargo fmt --check` in the core and fuzz crates: clean.
- `cargo test -j 2 --features engagement --lib engagement::`: 230 passed, on the branch brought up to `engagement-build`.
- `cargo build -j 2 --no-default-features --features engagement --lib`: clean.
- `cargo clippy -j 2 --features engagement --lib --tests -- -A clippy::approx_constant`: no findings in `src/engagement`.
- The time, value, grant, table and zone-name generators, run again: no diff beyond the vectors added here. The zone-name generator ran against the IANA release 2026f (`tzdata2026f.tar.gz`, SHA-256 `01b4a91c...4d3d`) and wrote its files unchanged. The tables generator also ran with `--ucd` against `DerivedCoreProperties.txt` 15.1.0. `ruff format` and `ruff check` are clean on the three edited generators.
- Fuzzing: all twelve engagement targets build on nightly. From refreshed seeds, `engagement_build_grant` ran 63,147 runs, `engagement_addresses` 2,144,100 runs and `engagement_grant_reader` 108,012 runs in 30 seconds each, with no failure.

## Round 14

Built from the round 14 verified fix list (Part 3) on `engagement-r14`, brought up to `engagement-build` at `51446e5e4`, which carries the record's round 14 text. The codes are the record's. No new code, note or rewrite kind, so `PENDING_IN_RECORD` stays empty.

### What changed

- **F14-9, a zero fraction is the whole second (conformance L1, canon R14-2).** `parse_grant_time_input` reads a fraction of one to nine zeros, on a time with `Z` or an offset, as that whole second, never canonical. So a builder writes `2027-03-08T14:00:00.000Z` (JavaScript's `toISOString`) and `2027-03-08T14:00:00.0000000+05:30` (.NET's round-trip format) with `Z` and reports `converted_to_utc`, and the validator refuses them as `not_canonical`. A non-zero fraction is still `time_fraction_not_allowed`, in both stages. A fraction on a local time with no offset is still `time_invalid`, because the local reader takes only `YYYY-MM-DDTHH:MM:SS`; so pandas' `2027-02-01T03:30:00.000` is never read as local time. This reverses round 6's text-only refusal of `.000`. Window and pause bounds, validity and `effectiveFrom` all read through the same function, so they all change. A copied bound is read as a grant time, so `.000Z` there is `not_canonical`.
- **F14-11, the shape of `statusLists` (canon R14-4).** `check_status_lists_size` gives `trust_input_invalid` for a `statusLists` that is not an object. Its paths are now the request's, as 3.9 gives them: `list_too_long` and the total's `too_large` at `/statusLists`, one credential's `too_large` at `/statusLists/<key>`, and the shape refusal at `/statusLists`.
- **F14-13, proof `created` (canon R14-6).** No code change. Verification already reads a proof's `created` with the core's grammar, so `-00:00` names the same instant as `Z`, and `signGrant` already refuses any `created` that is not the grant-time form. A unit test and a signed vector pin both.
- **F14-14, the room rule's detail (canon R14-7).** A wildcard on a 252 or 253 byte name is still `selector_form_not_allowed`. The detail now says the entry would match only the name itself and to write a selector object with `wildcardPolicy` `exact_only`. In the deny list and a raising criticality entry it adds the record's words: a bare name there is widened, and in the RoE route a deny entry takes the object through the `targetSelectors` extra. Allow and lowering entries do not get that clause, because a bare name there is `exact_only` already.
- **F14-19, two detail texts (conformance L6).**
  - A zone name that holds a space, such as `India Standard Time`, gets its own `time_zone_unknown` detail: it looks like an operating system's own zone name, such as Windows uses, and the IANA name should be written as `zone.tab` lists it, such as `Asia/Kolkata` for India Standard Time or `America/New_York` for Eastern Standard Time. No table of Windows names is kept. `Asia/Calcutta`, which converters give, is still `time_zone_legacy_name` with the detail naming `Asia/Kolkata`; the pinned release 2026f lists `Asia/Kolkata` in `zone.tab` and `zone1970.tab` and links `Asia/Calcutta` to it in `backward`.
  - A shorthand string that holds `://`, or a name followed by `:` and a port, keeps its family's code (`prefix_invalid` or `address_invalid`). Its detail says to write the host name alone, with no scheme, port or path, and names the host when it is a loose name (`edi.partnerco.example`). The check sits in `names::host_with_scheme_or_port_detail`, called from `addresses::shorthand_prefix`, so `targets.assets`, `hardDeny` and `assetCriticality.assets` all get it.
- **F14-7, a mark on an entry with `addressesUnknown` (bypass L3).** The `shared_address_deny` note's detail adds "nothing bounds these blocks, because this entry lists no addresses: list only the addresses these hosts share with the denied name". Vectors list note codes only, so no vector changed.
- **F14-20, U5 (conformance L7).** `pay.example` is now shorthand with `addressesUnknown`, and its one known address, `198.51.100.50/32`, is an `ipRange` deny entry with the same reason and category. Both entries stay, and the build adds the note `addresses_unknown`.

### Readings taken

1. **The room rule's extra clause follows the role.** The record's detail says "a bare name in this list is widened". That is true only in the deny list and in a criticality entry at or above the default. An allow or lowering entry gets the first half alone.
2. **Any space makes a name look like an operating system's.** The record says "a name that holds a space", so a name with a leading space, or a `/` and a space, gets the same detail. The detail names both examples, so it reads right for India Standard Time and for round 13's Eastern Standard Time.
3. **The verification vector for `created` uses the record's time.** `r14_13_created_minus_zero` is signed with `created` `2026-04-17T12:00:00-00:00`, the time section 10's Verification line names, though the other signed cases use the generator's `2027-03-01T00:00:00Z`. Both are before the check time.
4. **The 253-byte deny shorthand is refused, as the record says.** R14-7 offered to build it as `exact_only`; the record keeps the refusal and changes the detail, so the build follows the record.
5. **The pre-existing ruff findings in the time generator were fixed.** `ruff check` found a loop variable left unused and a closure reading loop variables; both are now explicit, and the generator writes the same files.

### Not built here

- **The decision layer (`inScope`).** Each waits for `in_scope` and its vectors:
  - F14-1: the FTP case (`203.0.113.10` on TCP 21 under a grant allowing only `exact_only www.example.com`, `asset_not_allowed`, `scopeViolation` true).
  - F14-5: the `idp`/`billing` scope-violation case (`hard_denied`, `scopeViolation` true, `resolutions` in `unchecked`).
  - F14-16 (conformance L3): the `address_not_resolved` skip for an address inside an allow prefix that holds the target's protocol and port, with the `shop.retailer.example` resolution case (allow at `198.51.100.10`, `address_not_resolved` at `192.0.2.99`). `address_not_resolved` appears nowhere in the built code yet.
  - F14-20: U5's decision answers with the new entries, and the `addressesUnknown` mark on allowed decisions.
  - A13-8 (F14-3): the U2 `10.20.3.5` cases on TCP 5432 (`hard_denied` with `matchedDeny` naming the database VLAN entry, and the same with a malformed `runStartedAt`). `matchedDeny` is filled by step 2 whatever the reason; item 13 asks with an ordinary target.
- **The host rule (F14-1, A16-16).** Sorting each connection by its bytes, every later ClientHello, QUIC Initial and DTLS ClientHello, and the closed lists are the gateway's rules. `host` and `nameBound` stay inputs here.
- **The API section by address (F14-2, A16-19).** The gateway's rule; the `notCarried` detail for `/targets/api` waits for `grantFromRoe`.
- **Wrapper instants (F14-4) and bytes into the C ABI (F14-12).** Floor to the nanosecond, the Swift `Date` and .NET `DateTime` `Kind` rules, and bytes written as an escaped string member, with the `wrappers.json` cases, wait for the eight wrappers.
- **`buildSubGrant` (F14-15, conformance L2).** A copied window cut to the child's validity and a copied validity cut to the child's window, with Engagement B's two sub-grant builds.
- **`grantFromRoe` (F14-22).** `documentId` from `engagement_id` alone, with the `"roe_version": 1.0` case (`wrong_type` at `/roe_version`, `documentId` `eng-2027-007`).
- **`verifyChain` (F14-11).** The JSON entry calls `check_status_lists_size`, whose paths are now the request's.
- **F14-6, F14-8, F14-10, F14-17, F14-18, F14-21, F14-23 to F14-25, and the F14-19 docs page.** Record sentences, amendments, owner questions and docs; no code. F14-10 (canon R14-3) keeps the second measure of a text record, as the record now says.

### Tests and vectors

- 239 engagement tests pass (230 before). New: `r14_zero_fraction_is_the_whole_second`, `r14_windows_zone_names_get_their_own_advice`, `r14_room_rule_detail_asks_for_a_selector_object`, `r14_host_with_scheme_or_port_gets_its_own_detail`, `r14_zero_fractions_build_as_whole_seconds`, `r14_mark_detail_with_addresses_unknown`, `r14_status_lists_shape`, `r14_deny_cell_with_scheme_or_port` and `r14_proof_created_is_read_with_the_core_grammar`. The property test `grant_times_are_idempotent` also reads each time with one to nine zeros after the seconds. `r13_status_lists_caps` now expects the request's paths and `trust_input_invalid`; `u5_builds_with_a_third_party_selector` expects two deny entries and `addresses_unknown`.
- One earlier vector flipped: `time/grant-times.json` builder `2027-03-08T14:00:00.000000000Z` was `time_fraction_not_allowed` and now builds (`2027-03-08T14:00:00Z`, not canonical); the same validator case is now `not_canonical`. No other vector refused `.000` with an offset.
- `time/grant-times.json`, new: builder and validator `2027-03-08T14:00:00.000Z`, `2027-03-08T14:00:00.0000000+05:30` (built; `not_canonical`), `2027-03-08T14:00:00.000000001Z` (`time_fraction_not_allowed`) and `2027-02-01T03:30:00.000` (`time_invalid`); validity in `Asia/Kolkata` from `2027-02-01T03:30:00.000Z` to `2027-02-15T09:00:00.0000000+05:30` (both converted) and from `2027-02-01T03:30:00.000` (`time_invalid` at `/validFrom`). The `.5Z` case is kept.
- `time/windows.json`, new: `zero_fraction` (U1's window from `.000-05:00` and `.0000000-04:00` bounds, the same bytes as U1, both converted) and `zero_fraction_copied` (`not_canonical`).
- `time/zone-names.json`, new: `India Standard Time` (`time_zone_unknown`) for the builder and the validator.
- `selectors.json`, new: the families `edi.partnerco.example:443` (`address_invalid`) and `https://edi.partnerco.example` (`prefix_invalid`); the record's 253-byte name (63 `a`, 63 `b`, 63 `c`, 49 `d`, `.example.com`) in `hardDeny` and in a raising criticality list (`selector_form_not_allowed`).
- `grants.json`:
  - builds: `r14_9_zero_fractions` (U1's grant from `.000Z`, `.0000000-04:00` and `.000-05:00` times, each `converted_to_utc`);
  - refusals: `r14_9_validator_zero_fraction` (`not_canonical` at `/validFrom`), `r14_9_nonzero_fraction` (`time_fraction_not_allowed`), `r14_9_local_time_with_zero_fraction` (`time_invalid`), `r14_19_deny_shorthand_with_port` (`address_invalid`) and `r14_19_deny_shorthand_with_scheme` (`prefix_invalid`), both at `/credentialSubject/engagement/hardDeny/1/target`;
  - signed: `r14_13_created_minus_zero`, a U1 proof with `created` `2026-04-17T12:00:00-00:00`, verified;
  - changed: `u5_mobile_backend_third_parties`, with the two deny entries and the note `addresses_unknown` (F14-20).
- `sizes.json`: the 129-credential case gives its path, `/statusLists`; new `statusListsShapes`, `[]` and `"x"` (`trust_input_invalid` at `/statusLists`).

### Round 14 checks

- `cargo fmt --check` in the core and fuzz crates: clean.
- `cargo test -j 2 --features engagement --lib engagement::`: 239 passed, on the branch brought up to `engagement-build` at `51446e5e4`.
- `cargo build -j 2 --no-default-features --features engagement --lib`: clean.
- `cargo clippy -j 2 --features engagement --lib --tests -- -A clippy::approx_constant`, and the no_std build under clippy: no findings in `src/engagement`.
- The time, value, grant, table and zone-name generators, run again: no diff beyond the vectors listed above. The zone-name generator ran against the IANA release 2026f (`tzdata2026f.tar.gz`, SHA-256 `01b4a91c...4d3d`), and the tables generator with `--ucd` (Unicode 15.1.0) and `--iana`; both wrote their files unchanged. `ruff format` and `ruff check` are clean on the three edited generators.
- Fuzzing: all twelve engagement targets build on nightly. From refreshed seeds, `engagement_build_grant` ran 39,435 runs, `engagement_grant_reader` 112,378 runs and `engagement_grant_time` 189,527 runs in 30 seconds each, with no failure.

## Round 15

Built from the round 15 verified fix list (Part 3) on `engagement-r15`, made from `engagement-build` at `841e03e48` and brought up to `c7de31603`, which carries the record's round 15 text. The codes are the record's. No new code, note or rewrite kind, so `PENDING_IN_RECORD` stays empty.

### What changed

- **F15-10, `false` on true-only members (conformance L4).** A builder now drops `false` on `targets.requireAddressMatch` and on each `stopConditions` flag, as the RoE route leaves them out, and reports `dropped_redundant` at the member's path. The validator refuses `false` there as `not_canonical`. So a request with `"requireAddressMatch": false` builds the same bytes as one without it, and a grant keeps one spelling. When no flag is `true`, the grant leaves `stopConditions` out; the `dropped_empty` note is still given only for a request's own `{}`. Any other value (`"false"`, `0`, `null`) is still `wrong_type`. `addressesUnknown: false` is still `wrong_type` in both stages. The new `names::read_droppable_flag` reads the two members; `read_true_flag` keeps `addressesUnknown`, and its doc comment says so.
- **F15-13, address caps (conformance L9).** `MAX_ENTRY_ADDRESSES` and `MAX_SHARED_ADDRESSES` are 4096, as a mark's `hosts` already was. So an entry's `addresses` and a mark's `addresses` hold up to 4096 blocks after merging, and the 4097th is `list_too_long`. `nat64Prefixes` stays at 64.
- **F15-6, the `created` option (canon L4).** No code change. `prepareSigning` and `signGrant` already read `created` with the validator's grant-time reader, as the record now says. A unit test pins both functions.
- **Canon L8, the zone detail.** `unknown_zone` now looks for any Unicode whitespace, a no-break space or a tab included; it used to look for the ASCII space alone. When the name, trimmed and with its inner whitespace written as `_`, is an accepted zone, the detail says "a zone name holds no spaces; write America/New_York" (or `Europe/London`, or `UTC`). It no longer gives operating-system advice for `America/New York` or ` Europe/London`. A name that still holds whitespace inside, such as `India Standard Time` with a no-break space, keeps the Windows advice. The code is `time_zone_unknown` in every case, for the builder and the validator.
- **F15-4, the Swift case (canon L1), the core's half.** `wrappers.json` is not built, so the case that sends a Swift `Date` waits for the wrappers. The core's answer for each instant the `Date` can become is now a decision vector (below).
- **Canon L9.** No change, as the verified file decides: the grammar already refuses a bound its offset moves out of range, and `time/grant-times.json` already tests it.

### Readings taken

1. **"Equal to U2's" means U2 without the member.** U2's request sets `requireAddressMatch` to `true`, so the request that writes `false` over it builds U2's grant without the member, the same bytes as the round 9 R9-12 build (with its `names_without_address_match` note).
2. **One `dropped_redundant` per flag.** Each `false` flag gets its own rewrite at its own path. A `stopConditions` object that held only `false` flags gets no `dropped_empty`, because the verified file keeps that note for a request's `{}`.
3. **The zone advice follows what is left.** The zone is named when trimming and `_` make an accepted zone, in any ASCII case, with `Etc/UTC` named as `UTC`. Otherwise the Windows advice is given when whitespace remains inside the trimmed name, and the general advice when nothing but whitespace was written. Round 14's test listed ` UTC` and `America/New York` as Windows-advice cases; they now get "write UTC" and "write America/New_York".
4. **The Swift pair lives in `time/decisions.json`.** The generator computes both instants from the binary64 value one step below 831020400.0 with Python's `math.nextafter` and exact fractions: floored, `2027-05-03T06:59:59.99999988Z` (120 ns before the bound); through `timeIntervalSince1970`, the bound itself. It stops if either differs from that.
5. **The 4096-block lists are stored as a rule.** Written out, they added about 1.1 MB and 37,000 lines. So a case holds `generated` instead: each item sets the case member at `path`, a JSON pointer into the case, to `count` IPv4 prefixes, the i-th (from 0) being `first` with its address raised by i times `stride`. All six lists use `10.0.0.0/24` with stride 512, which is every other /24. Each file's `description` says this in one line. The generators write a rule only when it gives back the exact list, and check that expanding the stored case gives the full case. The Rust runners expand with `engagement::expand_generated` (test-only), and `fuzz/seed_corpus.py` expands too, so the seeds hold the full lists. Round 13's 4097-host case is still written out, since host names do not fit this rule.
6. **The time generator writes a no-break space as `\u00a0`.** No earlier time vector held one, so only the new zone-name case shows it.
7. **The zone detail goes one step past the record's sentence.** Record 3.3.13 still says a name that holds a space gets the operating-system advice. The verified file makes canon L8 a detail-only change with no record text, so `America/New York` now gets "write America/New_York" while the record's sentence is unchanged. The code is the same in both readings.

### Not built here

- **F15-1 (decision layer, `inScope`).** One target per address of a named host, a name with no resolution giving no target, and the U2 `reports.corp.example.com` pair (`asset_not_allowed` at `10.20.0.41`, `hard_denied` at `10.20.3.9`). `in-scope.json` is not built, so no vector was added.
- **F15-2 (decision layer, `inScope`).** A step 1 deny has `criticality` null and `matchedDeny` null, with the `012.024.03.05`, `::ffff:a14:305` and `2852039166` cases. Waits for `inScope` and `in-scope.json`.
- **F15-3 (wrapper rule).** A Python `datetime` whose `utcoffset()` is `None`, refused and never sent to the core, under `TZ=Asia/Kolkata` and `TZ=America/New_York`. `wrappers.json` is not built, so no vector was added.
- **F15-4 and F15-5 (wrapper rules).** The Swift `Date(timeIntervalSinceReferenceDate: 831020400.0.nextDown)` case in `wrappers.json` and "never through `timeIntervalSince1970`"; C++ `sys_time` only, other clocks through `clock_cast`, `steady_clock` and `local_time` refused; the `ZoneInfo` sentence. They wait for the eight wrappers.
- **`verifyChain` (F15-7, canon L5).** `time` read by the target rules, with `time_offset_unknown` and `time_offset_out_of_range`. Waits for `verifyChain` and `verify.json`.
- **`statusListsText` (F15-7, canon L6).** Refusals at `/statusListsText` and `/statusListsText/<key>`, the key escaped by RFC 6901. Waits for the JSON entry.
- **`buildSubGrant` (F15-8, canon L7, and F15-10).** Copied `window.start` and `window.end` read by instant with the parent's text, and the drop applied after the merge, so a child's `{"onScopeViolation": false}` over a parent's `true` is `sub_grant_weakens_escalation`. Waits for `buildSubGrant` and `checkSubGrant`.
- **`hostFromLookup` (Part 7, conformance L1).** Held for the owner's answer to question 1; no target member was added.
- **F15-9, F15-11, F15-12, F15-14 to F15-17.** Record sentences, amendments, owner questions and docs; no code.

### Tests and vectors

- 242 engagement tests pass (239 before). New: `r15_entry_and_mark_address_caps`, `r15_created_option_is_read_as_a_grant_time` and `r15_zone_name_with_a_space_names_the_zone`. Changed: `require_address_match_needs_an_allow_domain_selector` (the `false` request builds U2's grant without the member, with `dropped_redundant`; the grant-side `false` is `not_canonical`), `stop_conditions` (the drop, the same bytes, the validator's `not_canonical`, and `addressesUnknown: false` still `wrong_type`), `entry_list_limits` (its 65-block case moved to the new caps test), `entry_addresses_are_aggregated_then_checked` and `shared_address_is_a_list_of_hosts_ports_and_addresses` (4097 refused, 4096 built), and `r14_windows_zone_names_get_their_own_advice` (a no-break space and a tab added; ` UTC` and `America/New York` moved to the new test).
- One earlier vector flipped: `grants.json` refusal `w14_require_address_match_false` (`wrong_type`) is gone; the same request now builds (below).
- `grants.json`:
  - builds: `r15_10_require_address_match_false` (U2 with `false`, built as U2 without the member, `dropped_redundant`), `r15_10_stop_condition_false` (`onScopeViolation` true and `onTargetDegradation` false, built with `onScopeViolation` alone) and `r15_10_stop_conditions_all_false` (U1's grant, no `stopConditions`, one `dropped_redundant` per flag);
  - equivalents (same-bytes partners): `r15_10_require_address_match_false_or_left_out`, `r15_10_stop_condition_false_or_left_out` and `r15_10_stop_conditions_false_or_left_out`;
  - refusals: `r15_10_require_address_match_false_in_grant` and `r15_10_stop_condition_false_in_grant` (validator, `not_canonical`), `r15_10_addresses_unknown_false` (`wrong_type`), `r15_13_entry_with_4097_addresses` and `r15_13_mark_with_4097_addresses` (`list_too_long`).
- `selectors.json` `sharedAddress`: the 65-block refusal and 64-block build are now 4097 blocks (`list_too_long`) and 4096 (built).
- `prefixes.json` `entryAddresses`, new: 4096 blocks (built, unchanged) and 4097 (`list_too_long`).
- `time/decisions.json`, new group `r15_swift_one_step_before_window_start`: `runStartedAt` `2027-05-03T06:59:59.99999988Z` against a `window.start` of `2027-05-03T07:00:00Z` (`run_start_invalid`), and `2027-05-03T07:00:00Z` (allowed).
- `time/zone-names.json`, new builder cases: `America/New York`, ` Europe/London` and `India\u00a0Standard Time` (`time_zone_unknown`).

### Round 15 checks

- `cargo fmt --check` in the core and fuzz crates: clean.
- `cargo test -j 2 --features engagement --lib engagement::`: 242 passed, on the branch brought up to `engagement-build` at `c7de31603`.
- `cargo build -j 2 --no-default-features --features engagement --lib`: clean.
- `cargo clippy -j 2 --features engagement --lib --tests -- -A clippy::approx_constant`, and the no_std build under clippy: no findings in `src/engagement`.
- The time, value, grant, table and zone-name generators, run again: no diff beyond the vectors listed above, and a second run of the three edited generators changes nothing. The zone-name generator ran against the local copy of IANA release 2026f, and the tables generator with `--ucd` (Unicode 15.1.0) and `--iana` (the 2026-12-22 snapshot); both wrote their files unchanged. `ruff format` and `ruff check` are clean on the three edited generators.
- After the lists became rules: the three files hold 2,201,157 bytes together (3,166,357 written out). Expanded, every case equals the written-out version, the 242 tests pass, and a second run of every edited generator changes nothing.
- Fuzzing: all twelve engagement targets build on nightly. From refreshed seeds (4814 in all), `engagement_build_grant` ran 34,605 runs and `engagement_grant_reader` 108,090 runs in 30 seconds each, with no failure.

## Round 16

Built from the round 16 verified fix list (Part 3, and the cheap lows) on `engagement-r16`, made from `engagement-build` at `0c11be35d` and brought up to `3879789fa`, which carries the record's round 16 text. The codes are the record's. The record's rewrite kind `converted_to_integer` joins the code's list, though only `grantFromRoe` will give it. `PENDING_IN_RECORD` stays empty.

### What changed

- **F16-4, `instantText` (canon M3; also closes canon L3 to L5 for the core).** A new module, `time/native.rs`. The section 9 entry is `record::instant_text(request) -> Result<String, GrantRefusal>`, the signature the record names (`GrantRefusal` is the code's name for the record's `Refusal`). It calls `time::instant_text`, which reads the request; the typed parts are `NativeInstant` (a `NativeValue` of `Count`, `Binary64` or `Binary32`, the unit and the epoch), `native_instant_ns` and `native_instant_text`. A float is read from its bits as the exact number `m * 2^e`, so no floating-point arithmetic touches the value. The instant is the value times `num / den` seconds plus `epochSeconds`, computed in 256-bit integers (a small four-limb type inside the module, no new dependency) and floored once toward the past, then written with `format_target_time`. When the numerator does not fit 256 bits, the quotient is at least 2^193 ns, far outside the range; so every answer is exact or `time_invalid`, and the record's "cannot compute exactly in its integer width" refusal never happens.
- **Conformance L1 (F16-14).** `reached_by_allow` takes `requireAddressMatch`. With the flag, the two name paths count only deny entries marked `addressesUnknown`; an entry that lists its `addresses` is reached only by an allow block that overlaps them. `contradicted_none_in_scope` passes the grant's flag. The check runs in the root builders only and gates no decision, so it narrows a refusal and never widens what a grant allows. Both doc comments say so.
- **Conformance L6, the detail (F16-17).** `read_int` still refuses a whole number written with a fraction or an exponent as `wrong_type`. When its value is in range, the detail now ends "write 10, not 10.0". Grants, requests and extras stay strict.
- **F16-2's code group.** `address_reserved_anycast` sits in section 4's "Target parse (decision reasons)" row now. The code's comments on the reason and on `check_reserved_anycast` say 3.8 step 1, and the code test reads that row. No decision changed: `inScope` is not built.

### Readings taken

1. **The refusal order and paths of `instantText`.** A request that is not an object is `wrong_type` at `""`. Then the first unknown member in byte order (`unknown_member`). Then the value members: none is `wrong_type` at `""`; more than one is `wrong_type` at the first of them in the order `count`, `binary64`, `binary32`, as the code points at `addresses` when an entry writes both `addresses` and `addressesUnknown`. Then the value's shape, `unit` and `epochSeconds`, each `wrong_type` at its own path. Last, a count past 128 bits, NaN, an infinity and an instant out of range, each `time_invalid` at the value's path. So a malformed unit is reported before an instant out of range.
2. **No `unit` is `missing_member` at `/unit`.** The record names `wrong_type` for none of the value members and for a malformed member, and gives `epochSeconds` a default, but says nothing about an absent `unit`. `missing_member` is the core's code for an absent required member, and section 4 has it. The record may want one word on it.
3. **`"-0"` as a count is zero.** The record's count grammar ("an optional `-`, no leading zero") is the JSON integer grammar, which allows it. It names the same instant as `"0"`.
4. **A count too large for 128 bits is `time_invalid`.** It is well formed, so not `wrong_type`, and at the smallest unit, 2^-63 s, it is still beyond 2^64 seconds.
5. **A unit member or an epoch out of range is `wrong_type`** (a malformed member), in the JSON reader and in the typed entry alike.
6. **The C++ decision cases live in `time/decisions.json`**, as round 15's Swift pair does, because `in-scope.json` is not built and the time step is what decides. They are asked at the record's times, `07:05:00Z` and `08:25:00Z`. The float case's pause starts at `08:00:00Z`; the record names only its end.
7. **The `10.0` detail shows the number as serde_json prints it.** So `10.0` and `1e1` both read "write 10, not 10.0", and `1.00` reads "write 1, not 1.0". serde_json reads a value `-0` as `-0.0`, so it is refused and reads "write 0, not -0.0" where 0 is in range, as 3.3.16 asks.
8. **`converted_to_integer` is in `codes::REWRITE_KINDS`.** The section 4 test counts the record's rewrite kinds, and the record now lists it. Nothing gives it until `grantFromRoe` is built.

### Not built here

- **F16-1, `aliases` as every name of every chain (bypass M1).** The decision layer, `inScope`: the core checks whatever `aliases` it is given; the `app.example.com` and `shop-123.saas-host.example` cases wait for `in-scope.json`.
- **F16-2, router anycast and forbidden ranges at step 1 (bypass M2).** `inScope` is not built, so there is no step order to change. `criticality` null for those reasons, and the `2001:db8:20::` and `2001:db8:30::` cases, wait for it.
- **F16-3, `until` ends at the first instant `verifyChain` would refuse (bypass M3).** `timeEdges` and `verifyChain` are not built. `time::opening` is the per-grant time part and reads no status list, so it still ends at `b` minus S. `timeEdges` will take the earlier of that and `v`, with the `verify.json` cases.
- **F16-5 and A14-4, approvals only from keys outside every agent (conformance M1).** Item 14's approval verifier; item 1's functions take no approval.
- **F16-6 and F16-7, the copied test and per-bound cuts (canon M1, M2).** `buildSubGrant`.
- **F16-10, F16-11 and F16-12 (bypass L1 to L3).** `inScope`.
- **F16-17, `10.0` in the RoE route with `converted_to_integer` (conformance L6), and F16-18, the `wildcard_policy_conflict` detail (conformance L7).** `grantFromRoe`. The record's RoE case is now `"roe_version": 1.5`; it lives in `roe-template.json`, which is not built, so no vector changed.
- **The wrappers calling `instantText`.** The eight typed wrappers, and the `wrappers.json` cases (C++ `double` and `float` time points, Swift, .NET, the Java `+18:00` case, the year 2300 in every language).
- **The JSON entry (`engagement_rules`).** Not built; it will answer `{"ok": text}` from `record::instant_text`.
- **F16-8, F16-9, F16-13, F16-15, F16-16, F16-19 to F16-21.** Record sentences, amendments, owner questions and docs; no code. Canon L1, L2, L6 and L7 needed none: the code was right.

### Tests and vectors

- 249 engagement tests pass (242 before). New: `r16_instant_text_floors_the_exact_value`, `r16_instant_text_refusals`, `r16_whole_numbers_with_a_fraction_name_the_integer`, `r16_reach_respects_require_address_match`, `r16_reach_by_name_needs_addresses_unknown_under_the_flag`, the vector runner `instants`, and the property test `native_instants_match_an_i128_reference` (8,192 fixed-seed cases: normal binary64 and binary32 values of any sign, exponents from -74 to 20, units up to 2^20 either way and any epoch, against one `div_euclid` in `i128`, and the same value as an integer count). `r13_reach_by_names_and_blocks` passes the flag off; `codes_are_snake_case_unique_and_named_by_the_record` reads the target parse row.
- `time/instants.json`, new, 54 cases, every expected value computed with Python `fractions`: the record's cases (C++ `double` minutes `417cc22c40444444` at `[60, 1]`, `2027-05-03T07:00:00.99999994Z`; C++ `float` `4ed7b071`, `2027-05-03T08:19:12Z`; the three Swift values; -1e-10 and -0.5; 1/3 s counts; .NET ticks; microseconds, milliseconds and nanoseconds; NaN and an infinity; `count` beside `binary64`; unit `[0, 1]`), and more: the year 2300 in nanoseconds, the range's two ends and one nanosecond past each, half a nanosecond before the year 10000 floored back in, subnormals, -0.0, the last .NET tick, the largest binary64, a 40-digit count, binary32 NaN and infinity, and each shape refusal. The generator checks the C++ arithmetic it cites: the `double` product `d * 6e10` is exactly `2027-05-03T07:00:01Z`, and the `float` product is `2027-05-03T08:20:20.290281472Z`.
- `time/decisions.json`, new groups: `r16_cpp_double_minutes_before_window_start` (`runStartedAt` `2027-05-03T07:00:00.99999994Z` against `window.start` `2027-05-03T07:00:01Z`, asked at `07:05:00Z`: `run_start_invalid`; the `std::chrono::floor` answer, the bound itself: allowed) and `r16_cpp_float_seconds_across_a_pause` (`runStartedAt` `2027-05-03T08:19:12Z` with a pause ending `08:20:00Z`, asked at `08:25:00Z`: `run_spans_pause`; the `float` multiply's `08:20:20.290281472Z`: allowed).
- `grants.json`: build `r16_14_address_match_leaves_listed_entry_unreached` (the bank's `all_subdomains bank.example` and `198.51.100.0/26` with `requireAddressMatch`, `cbs.bank.example` at `10.50.0.0/16` carrying `production_database`, `none_in_scope` built); refusals `r16_14_names_without_address_match_reach`, `r16_14_address_match_reaches_addresses_unknown` and `r16_14_address_match_block_reaches_listed_address` (each `deny_category_mismatch` at `/credentialSubject/engagement/hardDenyCategories/production_database`).
- No earlier vector flipped.

### Round 16 checks

- `cargo fmt --check` in the core and fuzz crates: clean.
- `cargo test -j 2 --features engagement --lib engagement::`: 249 passed, on the branch brought up to `engagement-build` at `3879789fa`.
- `cargo build -j 2 --no-default-features --features engagement --lib`: clean.
- `cargo clippy -j 2 --features engagement --lib --tests -- -A clippy::approx_constant`, and the no_std build under clippy: no findings in `src/engagement`.
- Every generator run again: time, value, grant, tables (with `--ucd`, Unicode 15.1.0, and `--iana`, the 2026-12-22 snapshot) and zone names (the local copy of IANA release 2026f). No diff beyond the vectors listed above, and a second run of the two edited generators changes nothing. `ruff format` and `ruff check` are clean on the two edited generators and on `fuzz/seed_corpus.py`.
- Fuzzing: a new target, `engagement_instant_text`, reads a JSON `instantText` request, or 41 raw bytes as a typed instant, and checks that every answer parses back to the same instant and that a nanosecond count from 1970 comes back unchanged. All thirteen engagement targets build on nightly. From refreshed seeds (4931 in all, 54 of them for the new target), `engagement_instant_text` ran 1,773,017 runs, `engagement_grant_reader` 95,779 runs and `engagement_grant_time` 190,219 runs in 30 seconds each, with no failure.

## Round 17

Built from the round 17 verified fix list (Part 3) on `engagement-r17`, made from `engagement-build` at `1505c2c72` and brought up to `f806a3595`, which carries the record's round 17 text. The codes are the record's: `status_near_stale` is in section 4's decision reasons, so `PENDING_IN_RECORD` stays empty.

### What changed

- **F17-2, the time-module half (bypass M2).** A new pure function, `time::last_cutting_pause_start(grants, t_ns)`. It gives the latest `start`, at or before the time, of a pause of any grant that shares an instant with the chain's hours, or `None`. The chain's hours are the instants inside every grant's validity, window and weekly hours, read through each grant's own recorded schedule, with pauses ignored. Between two offset changes of any grant, every offset is fixed, so the chain's weekly hours there are one set of UTC minutes of the week (`weekly::UtcWeek`). The function builds that set once per stretch and tests each pause against it a word of minutes at a time, latest start first, each pause once even when a sub-grant copies it. So a pause that lasts for years costs no more than its stretches, and 16 grants of 1024 pauses answer at once.
- **F17-1, the time-layer part (bypass M1).** `verifyChain` is not built, so the status edge `v` is an input. `time::check_time_and_status(g, t, S, run, edge)` runs `check_time`, and when that allows, denies `status_near_stale` when `t + S` is at or after the grant's edge. The reason is last in `DECISION_REASONS`, so no earlier reason changes. `time::time_edges(grants, v, t, run, clockSkewSeconds)` is the time part of `timeEdges`: the chain's opening (the intersection of every grant's `opening`), with `until` the earlier of that and `v - S`, and `lastCuttingPauseStart` beside it whether the opening is null or not. `check_time` and `opening` keep their signatures.
- **F17-8 (canon L1), the integer detail.** `read_int` no longer repeats the number as read. A whole number in range, written with a fraction or an exponent, gets ": write 10". The integer is named only below 2^53 in size, and never for negative zero, so `9007199254740993.0` and `-0` get the plain detail. The code stays `wrong_type`.
- **F17-10 (canon L4).** The `cpp_double_minutes` case's `about` text now reads "exactly 59 and 19813/32768 ns before the window bound 2027-05-03T07:00:01Z that std::chrono::floor gives; the floored answer is 60 ns before it". The generator computes both numbers and stops if either differs.
- **F17-9 (canon L2, L3).** No code change. `time/instants.json` gains the one missing case, `binary64` beside `binary32` (`wrong_type` at `/binary64`). `count` `"-0"`, no `unit` and the 40-digit `count` were already there.
- **F17-13 (conformance L2).** `EngagementModel` gains `Continuous` (`continuous`) and `Triggered` (`triggered`). Both details read "engagementModel is one_time, recurring, continuous or triggered".
- **F17-11 (canon L6).** No code change. A unit test pins the order the record now states: each proof check runs over every proof before the next check.

### Readings taken

1. **`v` per grant and per chain.** `check_time_and_status` takes one grant's status edge, the earliest `v` of the lists its `credentialStatus` names, so `inScope` can name the grant. `time_edges` takes the chain's edge, the earliest over its grants: `until` depends only on that.
2. **`time_edges` takes the target's skew.** It computes S itself, the largest of `clockSkewSeconds` and every grant's `minClockSkewSeconds`, as `timeEdges` does. `check_time`, `check_time_and_status` and `opening` still take S.
3. **At or past `v`, the time layer says `status_near_stale`.** There `verifyChain` refuses first with `status_stale`, so `inScope` never reaches step 3. No decision vector sits at or past `v`; one opening vector does, and gives null.
4. **Negative zero names no integer.** Part 3 of the verified file expected "write 0" for `-0` and `-0.0`. The lead's brief asks for a plain detail for `-0`, and the record's rule names an integer only for a number written with a fraction or an exponent. serde_json reads `-0` and `-0.0` alike, so both get the plain detail. `0.0` still names 0.
5. **The status edge in the vectors is a group input.** A group in `time/decisions.json` or `time/openings.json`, or a chain in `time/cutting-pauses.json`, may carry `statusEdge`, with the list it comes from in `statusList` for people. The generator computes `statusEdge` from the list by section 6's rule: one nanosecond after the newest proof's `created` plus `statusMaxAgeSeconds`, or after `validUntil` plus `verificationSkewSeconds`, whichever is earlier.
6. **The engagement-model sub-grant case waits.** `sub_grant_changes_engagement` belongs to `checkSubGrant`, which is not built, so `grants.json` holds only the four builds and the refusal.

### Not built here

- **The decision layer.** `inScope` step 3 across a chain with the first grant's `grantIndex` (the `[R, G1]` case), `verifyChain` computing each grant's `v` from its lists, and the `verify.json` cases of F17-1 and F17-11, with the record's allowed `action` and `autonomyLevel` inputs. F17-3 (the shared-address exception and its `in-scope.json` case under the grant that allows `api.example.com` on TCP 443), F17-4 (every IPv4 address a refused spelling names), F17-5 (the step 1 order) and F17-6 (every error halts). The JSON entry's `instantText` member `request` (F17-9) and the `timeEdges` answer as JSON.
- **The item 14 and item 16 parts.** A14-1 (the approval rule that reads `lastCuttingPauseStart`), A14-4 (only a person's key approves what the client reserved), A16-9 (gateway faults halt testing) and A16-11 (the status cut S seconds early). The core gives each what it needs: `last_cutting_pause_start`, `check_time_and_status` and `time_edges`.
- **The RoE route.** `grantFromRoe`: the RoE's `engagement_model` with the four values (F17-13), the document ID for `roe_version: 1.0` (F17-16), the four spreadsheet details (F17-17) and the `roe-template.json` cases.
- **F17-7, F17-12, F17-14, F17-15, F17-18 and F17-19.** Record sentences, amendments, owner questions and docs; no code.

### Tests and vectors

- 260 engagement tests pass (249 before). New: `r17_last_cutting_pause_start_singapore`, `r17_last_cutting_pause_start_chain`, `r17_last_cutting_pause_start_edges`, `r17_last_cutting_pause_start_through_the_schedule` (New York across the March change, and a two-year London pause over four changes), `r17_last_cutting_pause_start_at_the_caps` (16 grants of 1024 pauses), `r17_status_near_stale_and_the_opening`, `r17_engagement_models`, `r17_proof_checks_run_over_every_proof_in_turn`, the vector runner `cutting_pauses`, and two property tests with fixed seeds. `r17_last_cutting_pause_start_matches_a_slow_scan` checks chains of one to three overlapping grants against a scan of every whole minute and every bound inside each pause, local time read straight from the zone data. `r17_status_edge_cuts_where_the_time_step_waits` checks that `until` is the earlier of the opening's end and `v - S`, that the time step refuses there and allows one nanosecond before it wherever the rest allows, and that `status_near_stale` comes exactly when `t + S` reaches `v`. Changed: `r16_whole_numbers_with_a_fraction_name_the_integer` (the endings are now "write 10" and "write 1", negative zero and `9007199254740993.0` name nothing), and the time module's section 4 test now accepts a pending reason too. The decisions and openings runners call the new functions and check that, with no status edge, they give the old answers.
- `time/cutting-pauses.json`, new: 9 chains, 20 checks, each opening and `lastCuttingPauseStart` computed by walking one second at a time through each grant's recorded offsets, and each opening checked against the intersection of the grants' openings. The record's Singapore cases (Tuesday 18:00, null; Wednesday 12:00 in the freeze; Thursday 18:00, `2027-05-04T16:00:00Z`), the freeze's first instant and the second before it, the root alone with the Thursday 18:00 to 19:00 pause (which then counts), the chain `[R, G1]` (the freeze still), a pause ending exactly at 18:00 (null) and one minute later (counts), a grant with no weekly hours, a root pause outside a sub-grant's window, New York across the March change, and Singapore with a status edge.
- `time/decisions.json`, new groups `r17_1_status_near_stale` (with S 120, allowed at `12:58:00Z`, `status_near_stale` at `12:58:00.000000001Z`; with no skew, allowed at `13:00:00Z`), `r17_1_status_near_stale_min_skew`, `r17_1_status_list_valid_until` (`status_near_stale` at `12:29:00.000000001Z`) and `r17_1_status_near_stale_is_last` (a pause and the run limit come first).
- `time/openings.json`, new groups `r17_1_status_edge` (`until` `13:00:00.000000001Z` with no skew and `2027-03-16T12:58:00.000000001Z` at S 120), `r17_1_status_edge_min_skew` (the attacker's case, asked at `12:10:00Z`), `r17_1_status_edge_valid_until` (`12:31:00.000000001Z`, and `12:29:00.000000001Z` at S 120) and `r17_1_window_end_before_the_status_edge`.
- `time/instants.json`: the new case `binary64_and_binary32`, and the corrected `about` text of `cpp_double_minutes`. No expected value changed.
- `grants.json`: builds `r17_13_engagement_model_recurring`, `_continuous` and `_triggered`; refusals `r17_13_engagement_model_scheduled_recurring` (builder) and `r17_13_engagement_model_scheduled_recurring_in_grant` (validator), each `engagement_model_unknown`.
- No earlier vector flipped. The round 16 sentence "the same with `clockSkewSeconds` 120 gives the same `until`" was a `verify.json` case, which is not built.

### Round 17 checks

- `cargo fmt --check` in the core and fuzz crates: clean.
- `cargo test -j 2 --features engagement --lib engagement::`: 260 passed, on the branch brought up to `engagement-build` at `f806a3595`.
- `cargo build -j 2 --no-default-features --features engagement --lib`: clean.
- `cargo clippy -j 2 --features engagement --lib --tests -- -A clippy::approx_constant`, and the no_std build under clippy: no findings in `src/engagement`.
- Every generator run again: time, value, grant, tables (with `--ucd`, Unicode 15.1.0, and `--iana`, the 2026-12-22 snapshot) and zone names (the local copy of IANA release 2026f). No diff beyond the vectors listed above, and a second run of the two edited generators changes nothing. `ruff format` and `ruff check` are clean on both.
- Fuzzing: `engagement_window` now also runs `time_edges` on every window it builds, with a status edge a minute ahead, and checks that the time step refuses at `until` and that the latest cutting pause is one of the grant's, at or before the time. All thirteen engagement targets build on nightly. From refreshed seeds (4957 in all), `engagement_grant_time` ran 203,412 runs, `engagement_instant_text` 1,847,727 runs and `engagement_window` 709,658 runs in 30 seconds each, with no failure.

## Round 19

Built from the round 19 verified fix list (Part 3, "build now") on `engagement-r19`, made from `engagement-build` at `33bdc3a76` and brought up to `1791af846`, which carries the record's round 19 text.

### What changed

- **F19-1 (F19-10), one order for a selector's checks.** `check_domain_selector` now runs the name, the policy and its roles, `maxDepth` and approval as the request wrote them, then the room rule (B = 0 refuses every wildcard; a builder caps a deeper selector), then third parties, public suffixes, `sharedAddress` and the metadata table. The validator's `not_canonical` for a selector a builder would cap moves to the very end, after every other check, with the same two details and paths. So a value refused anyway gets one code in both stages. The doc comment says the same order. Acceptance and the written output do not change; only the codes of inputs that fail two checks move.
- **F19-6 (F19-11).** `read_entry` in `addresses/services.rs` names the byte-smallest unknown member of a service entry, as `read::first_unknown` does. Before, it named the first in map order, which is input order with `std` and byte order without it.
- **F19-3 (F19-17).** `verify_grant` and `check_grant_proofs` are `pub(crate)`, marked `#[cfg_attr(not(test), allow(dead_code))]` until `verifyChain` calls them, so there is no public single-grant check. No caller outside the crate used them, the fuzz targets included. The module comment and `validate_grant`'s comment no longer link to them. `GrantRefusal` gains `pub index: Option<usize>`, `None` everywhere in this layer; its JSON form carries `index` only when set, before `documentId`. `prepare_signing`, `sign_grant` and `validate_grant` keep their signatures: the verified file moves the record to the code there.
- **F19-2 (F19-14).** Every allow-block refusal a builder gives on a block that is not one written block now ends with "; the written blocks X and Y form B" (or "the written block X gives B"): forbidden ranges, carrying ranges and the metadata address, as special ranges already did. The helper is split: `written_blocks_formed` names the written blocks with no reference to the special classes, and `acknowledging_builds_it` adds the special-range sentence. `block_path` is unchanged: the path names the first written selector, in request order, that formed the block. The special-range detail is byte for byte what it was.

### Readings taken

1. **Third parties read the capped policy.** "Every later check reads the rewritten selector", so `third_party_not_exact` tests the capped policy. A cap never writes `exact_only`, so the answer is the one the request's own policy gave.
2. **The two map orders in one test binary.** With `std`, the core's map keeps the input's order, so the new test builds the service entry in all 24 orders of its four members, which holds both the input order (`zz` before `aa`) and byte order. The services tests also ran in the `no_std` build, with `--no-default-features --features engagement` (with `alloc` alone the engagement module is not compiled): serde_json's map is a B-tree there.
3. **The detail is checked by a unit test, not the vector.** The `grants.json` refusals pin code and path only, as every refusal there does, because a detail is plain English and not part of the contract.
4. **Section 9's parameter names.** The record names `check_status_lists_size`'s argument `status_lists` and `sign_grant`'s `options`; the code keeps `lists` and `opts`. The types match.

### Not built here

- **The decision layer, F19-7.** 3.8's four rules for a caller that checks destinations named in a tool call's arguments are `inScope` behaviour, not built yet.
- **The decision layer, F19-7's vectors.** The four U2 argument-check lines of section 10 (`10.20.1.10` with `configuration_change` and with `bounded_exploitation_attempts`, `10.20.0.7` on TCP 8080, `10.30.0.5`) wait for `in-scope.json`.
- **The decision layer, F19-12.** Each grant's step 7 reading its own effective criticality, and the Chains case with `grantIndex` 1, wait for chains and `inScope`.
- **The decision layer, F19-13.** The escalation and person directions of `chain_reason_never_hides_a_reservation` wait for `checkSubGrant` and chains.
- **The RoE route, F19-10.** `grantFromRoe`'s two 3.10 paths for a wildcard missing `max_depth` or `approval_reference`, in that order, wait for the mapper.
- **Item 13.** A13-8's new argument rules (a deny refuses, an approval reason holds the call, only a non-critical host outside the scope is carried) and A13-6's "a call ends when its run ends" are item 13's to build.
- **Item 14.** A14-4 (an approval meets every decision of its call, binds to the leaf, the actor and the call), A14-2 (the class from `actions.classes`, a call asked at its highest level) and A14-1 (a `pause_and_escalate` timeout ends a standing approval) are item 14's to build.
- **F19-8, F19-9, F19-15, F19-16 and F19-18.** Record sentences only; no code.

### Tests and vectors

- 263 engagement tests pass (260 before). New: `r19_6_unknown_service_member_by_byte_order` (every order of the four members, build and validate, from text with `zz` first, and `Zz` before `aa` by bytes), `r19_2_every_allow_block_refusal_names_the_written_blocks` (the detail names `192.0.0.0/3` and `224.0.0.0/3`, a block written whole keeps the plain detail, and with the two written the other way round the path still names entry 0) and `r19_3_refusal_index` (no index in this layer, and the JSON form with and without one).
- `selectors.json`: eight new cases, each in `build` and in `validate` with one result, on the names `a`×63 `.` `a`×63 `.` `a`×63 `.` `a`×N `.example` (N = 52, 50 and 49, so 252, 250 and 249 bytes and B = 0, 1 and 2): `missing_max_depth` and `max_depth_invalid` at `/maxDepth` for an allow `all_subdomains` at B = 0 with no `maxDepth` and with `maxDepth` 1; `max_depth_invalid` for a deny `name_and_subdomains` carrying `maxDepth` 3; `approval_not_allowed` for one carrying `approvalReference`; `wildcard_unapproved` at `/approvalReference` at B = 0, 1 and 2; and `third_party_not_exact` for a capped allow `all_subdomains` with `thirdPartyAuthorization` at B = 1. The description states the order.
- `services.json`: one new case, `[{"protocol": "tcp", "ports": ["443"], "zz": 1, "aa": 1}]`, `unknown_member` at `/0/aa`. The description says which member is named.
- `grants.json`: one new refusal, `r19_2_aggregated_block_forbidden`: `targets.assets` of `192.0.0.0/3` then `224.0.0.0/3`, each TCP 443, `address_range_forbidden` at `/credentialSubject/engagement/targets/assets/0`. The generator checks with `ipaddress` that the two collapse to `192.0.0.0/2`, which overlaps `224.0.0.0/4`, and that `192.0.0.0/3` alone touches no forbidden range.
- No existing vector changed: every diff is an addition, apart from the two description strings.

### Round 19 checks

- `cargo fmt --check` in the core and fuzz crates: clean.
- `cargo test -j 2 --features engagement --lib engagement::`: 263 passed, on the branch brought up to `engagement-build` at `1791af846`.
- `cargo test -j 2 --no-default-features --features engagement --lib engagement::addresses::tests`: 46 passed, the services vector and the new test among them. The whole engagement suite in that build passes but for `proofs_verify_and_refuse_in_order`, which signs with ML-DSA and needs random bytes the `no_std` build cannot draw ("rng: no random source in a no_std build"); that test is unchanged this round.
- `cargo build -j 2 --no-default-features --features engagement --lib`: clean.
- `cargo clippy -j 2 --features engagement --lib --tests -- -A clippy::approx_constant`, the same without `--tests`, and the no_std build under clippy: no findings in `src/engagement`.
- Every generator run again: time, value, grant, tables (with `--ucd`, Unicode 15.1.0, and `--iana`, the 2026-12-22 snapshot) and zone names (the local copy of IANA release 2026f). No diff beyond the vectors listed above, and a second run of the two edited generators changes nothing. `ruff format` and `ruff check` are clean on both.
- Fuzzing: `engagement_names` now also checks F19-1's rule: for every policy, every role and every mix of `maxDepth` and `approvalReference` present or absent, the builder and the validator give one code and path, the builder-only `third_party_unapproved` aside, and the validator refuses a value the builder accepts only as `not_canonical` for a cap. All thirteen engagement targets build on nightly. From refreshed seeds (4960 in all), `engagement_names` ran 113,283 runs, `engagement_build_grant` 33,426 runs and `engagement_services` 1,549,730 runs in 30 seconds each, with no failure.

- A no_std build signs grants with Ed25519 only: ML-DSA-44 signing needs fresh random bytes, which only a std build has. Checking proofs needs no randomness and works the same in both builds; the record tests run in both.

## Round 21

Built from the round 21 verified fix list (Part 3, "build now") on `engagement-r21`, made from `engagement-build` at `d79a79d18`. Only F21-2 changes built code.

### What changed

- **F21-2 (M5, L8). Loopback is a forbidden range.** `scripts/gen_engagement_tables.py` drops the `loopback` class and adds `127.0.0.0/8` and `::1/128` to the forbidden list, in the order `0.0.0.0/8`, `127.0.0.0/8`, `224.0.0.0/4`, `240.0.0.0/4`, `::/128`, `::1/128`, `ff00::/8`. `addresses/tables.rs` and `versions.json` are regenerated with the same `--ucd` (Unicode 15.1.0) and `--iana` (the 2026-12-22 snapshot) inputs. The special-range table's SHA-256 is now `236835e85d5619ec4fcdd48d00286146cab4a4f0ce7b32f5dc3229d5276aa448`, the value the verified file computed for that order, and `versions_record_the_tables` rebuilds the same value from the compiled table. An allow block that overlaps loopback is `address_range_forbidden` at build and at validation, whatever `acknowledgedRanges` holds, and `is_forbidden` is true for every loopback address, which step 1 reads when it is built.
- **The `loopback` token.** `RangeClass::parse("loopback")` stays `range_class_unknown`, with the detail `"loopback" is not a special-range class: loopback (127.0.0.0/8 and ::1/128) is never allowed, because it names the sender's own host`. Every other unknown token keeps the plain detail. The comment on `forbidden_ranges()` names the two new ranges.
- **Left as it was.** `carryingExcept` stays `::/128` and `::1/128`: neither is an IPv4-compatible address. The carrying check for prefixes goes by role and never reads the forbidden list, so deny and raising criticality prefixes over loopback stay valid, and the `::1/128` deny case in `prefixes.json` is still `ok`. `127.0.0.1` and `::1` stay valid in `resolutions` and in an entry's `addresses`.

### Readings taken

1. **The two class rows keep their place.** The rows for `127.0.0.1` and `::1` in `addresses.json` change in place (`forbidden` true, no class), so the vector diff is exactly the two rows the verified file names.
2. **F21-4 is decision-layer only.** Comparing an `address` that fails only for one trailing dot, such as `169.254.169.254.`, without the dot is one of step 1's comparisons, which are `inScope` behaviour. The host-side helper `names::trailing_dot_fallback` already exists; no address-side helper is added until `inScope` calls one.

### Not built here

- **The decision layer, F21-1.** 3.8's rule that a destination named in a tool call's arguments passes only if the gateway would carry the same traffic, and its vectors (the four U2 argument cases with `autonomyLevel` `L1`, `10.20.0.250` on TCP 9000, and the link-local `169.254.95.118` case), wait for `inScope` and `in-scope.json`.
- **The decision layer, F21-2 and F21-4.** `127.0.0.1` and `::1` as targets in Special and forbidden addresses, step 1 comparing `169.254.169.254.` without its dot (and its Scope violations case), and the RoE mapper's `address_range_forbidden` for a loopback `ip_ranges` entry wait for `inScope` and `grantFromRoe`.
- **Item 13.** A13-8, rewritten around 3.8's rule (every form read, no port guessed, targets carrying the call's level and the gateway's skew and resolutions, the gateway's refusals and link-local addresses applied, held calls asked again, callbacks held for an operator), is item 13's to build.
- **Item 14.** A14-4's change (argument answers read like a connection's, and an approval judged again at release) is item 14's to build.
- **Item 16.** A16-2 (mail servers and dropped addresses for item 13, and lookups of names outside the scope) and A16-22 (item 13's executor and item 14's approval service on the list, and the lists handed to item 13) are item 16's to build.
- **F21-3, F21-5 and F21-6.** Record sentences only; no code.

### Tests and vectors

- 263 engagement tests pass in the std build, as before: no test was added, three changed. `special_classes_and_forbidden_ranges`: the token list has no `loopback`; `RangeClass::parse("loopback")` is `range_class_unknown` with a detail that says loopback is never allowed; `::1` and `127.0.0.1` have no class; `127.0.0.1`, `127.255.255.255` and `::1` are forbidden, and `126.255.255.255`, `128.0.0.0` and `::2` are not. `allow_blocks_pass_the_checks_in_order`: `127.0.0.0/8`, `::1/128` and `127.0.0.1/32` are `address_range_forbidden` with no acknowledgement, and they and `126.0.0.0/7` stay so with every class acknowledged. `acknowledgements_no_allow_block_uses_are_dropped`: `benchmarking` with the allow block `198.18.0.0/15` takes the place of `loopback` with `::1/128`, the sorted list is `[benchmarking, private_use]`, `["benchmarking", "multicast"]` is still `range_class_unknown` at `/1`, and `["link_local", "loopback"]` is `range_class_unknown` at `/1` (and `["loopback"]` at validation).
- `addresses.json`: the class rows for `127.0.0.1` and `::1` are now `forbidden` true with no class.
- `prefixes.json`: two new allow-block cases, `127.0.0.0/8` and `::1/128`, each with `acknowledgedRanges` `[]` and `address_range_forbidden`.
- `versions.json`: `specialRanges.sha256` is `236835e85d5619ec4fcdd48d00286146cab4a4f0ce7b32f5dc3229d5276aa448`.
- Unchanged, checked by rerunning every generator: `grants.json`, `selectors.json`, `services.json`, `names.json`, `sizes.json`, the `time/` vectors, and every other `prefixes.json` and `addresses.json` case. Those that name a loopback address keep their values: `127.1` (`address_ipv4_nonstandard`) and `::1` among the address spellings, `::1` among the anycast cases (null), and `::1/128` as a deny prefix (`ok`). No grant there allows or acknowledges loopback. The grant generator's check for `r19_2_aggregated_block_forbidden` now also confirms that `192.0.0.0/3` alone misses `127.0.0.0/8`.
- Unit tests that name a loopback address and stay as they were: `carrying_rules_for_prefixes_by_role` (`::1/128` kept for every role), the address check that `::` and `::1` are not IPv4-compatible, the `127.1` spelling case, and the names test that refuses `::1` as a host (`host_is_address`).

### Round 21 checks

- `cargo fmt --check` in the core and fuzz crates: clean.
- `cargo test -j 2 --features engagement --lib engagement::`: 263 passed, on the branch brought up to `engagement-build` at `3a456516d`, which carries the record's round 21 text.
- `cargo test -j 2 --no-default-features --features engagement --lib engagement::`: 263 passed, the whole engagement suite, with no failure.
- `cargo clippy -j 2 --features engagement --lib --tests -- -A clippy::approx_constant`, the same without `--tests`, and both again in the no_std build: no findings in `src/engagement`.
- Every generator run again: time, value, grant, tables (with `--ucd`, Unicode 15.1.0, and `--iana`, the 2026-12-22 snapshot) and zone names (the local copy of IANA release 2026f). No diff beyond the vectors listed above, and a second run changes nothing. `ruff format` and `ruff check` are clean on the three edited generators.
- Fuzzing: all thirteen engagement targets build on nightly. From refreshed seeds (4962 in all), `engagement_addresses` ran 2,042,759 runs and `engagement_prefixes` 31,476 runs in 30 seconds each, with no failure. `engagement_prefixes` checks every block against the allow-block checks with every class acknowledged, so loopback blocks now take the forbidden path there.
