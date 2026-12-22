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
| Special ranges | profile `vouch-engagement-grant/1`, with round 6's two IANA entries | `108e75ee883671b61c5e85bb59fac84b5e7345904433d41b00526714087ad4c8` |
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
