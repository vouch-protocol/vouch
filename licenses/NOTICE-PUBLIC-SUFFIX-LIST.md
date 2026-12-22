# Notice: Public Suffix List

Vouch Protocol's engagement grant uses data from the Public Suffix List
(https://publicsuffix.org/) to tell where a domain stops belonging to one
owner. That data is not under the Apache License 2.0 that covers the rest of
this repository. It is under the Mozilla Public License, version 2.0:
https://mozilla.org/MPL/2.0/.

These files hold the list's data, and each stays under MPL-2.0:

- `core/vouch-core/src/engagement/names/public_suffix_table.rs`, generated from
  the list. Its header carries the MPL-2.0 notice.
- `test-vectors/engagement-grant/public-suffix.json`, lookups computed from
  the list.

The source form is `public_suffix_list.dat` at commit
`d729554e29b6cf14f822b83daea8bcfd79b81df3` of
https://github.com/publicsuffix/list (committed 2026-12-21T22:43:22Z, SHA-256
`c9a9817dacf6d7c9b1a7032a506028a5c075b73b9a6800a3bf88ef09aa5301ef`). Anyone can
fetch that exact file from the repository and rebuild the table with
`scripts/gen_public_suffix_table.py`, which is under Apache-2.0.
`test-vectors/engagement-grant/versions.json` records the same commit, time and
digest.

A binary built from this repository with the `engagement` feature holds the
table. The table's source form is available as described above, as section 3.2
of the MPL-2.0 asks.
