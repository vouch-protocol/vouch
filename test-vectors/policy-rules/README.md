# Policy rules decision vectors

The cross-language contract for the policy rules matcher. Every implementation
loads `rules.json`, runs the calls in `cases.json`, and must produce the same verdict,
the same reason string, and the same rule id.

| File | What it is |
|---|---|
| `rules-load.json` | Rules-file load vectors: each case is a file (extension, text) that must load (`ok`) or be refused (`deny_all`), which pins the YAML and JSON dialect the loaders agree on. |
| `rules.json` | The shared rule set. Actions are named after the glob behaviour they exercise, so a failing case names its own cause. |
| `cases.json` | 143 calls with their expected decisions. |

## Running them

| Language | Command |
|---|---|
| Python | `pytest tests/test_policy_rules_vectors.py tests/test_policy_rules_load_vectors.py` |
| TypeScript | `cd packages/sdk-ts && npm test` (the YAML files need a parser of the caller's, so they are not read there) |
| Go | `cd go-sidecar && go test ./policy/` (the calls; Go has no loader for a rules file of its own) |

All run in CI wherever the other shared vectors run.

## The shape of a case

```json
{
  "name": "deep: two segments below",
  "action": "deep",
  "target": "files",
  "resource": "reports/2026/q3.txt",
  "expect": { "allow": true, "reason": "allowed", "rule_id": "deep" }
}
```

`did` defaults to the top-level `did` in the file and is stated per case only
when a case is about a different one. `rule_id` is checked only when the case
states it, so a case can assert a verdict without pinning which rule produced
it. A case carrying its own `rules` object uses that document instead of
`rules.json`, which is how load-time behaviour is covered without a file per
case.

## What the cases cover

- **Glob depth.** `*` is exactly one segment and never crosses a `/`; `**` is
  any number including zero; a trailing `/**` also matches the bare prefix.
- **Non-path resources.** A string with no `/` is a single segment, so
  `public.*` matches `public.customers` and `public.a.b`. `.` is literal.
- **Normalisation.** Leading slash, duplicate slashes, `.` segments, trailing
  slash, and interior `..` all resolve before matching.
- **Traversal.** `reports/../etc/passwd` normalises to `etc/passwd` and falls
  outside a `reports/**` rule. A resource that climbs above its own root is
  refused outright rather than clamped, and reports `invalid resource` rather
  than `resource outside scope`.
- **Unusable resources.** Empty, slashes only, dot segments only, NUL, a C0
  control character, a newline, and a C1 control character.
- **Web addresses.** A resource that starts with a scheme and `://`, after an
  optional method word (`GET https://api.example/items?page=2`, as an HTTP
  guard writes a request), keeps everything from its first `?` or `#` as one
  piece, on the segment before it. A `**` cannot reach into that piece, its
  text cannot stand in for a segment, and a `*` inside it stops at a `/`. A
  `.` or `..` part in the path, written plainly or encoded, or between slashes
  after the `?` or `#`, makes the address unusable. `?v=1.2` holds no such
  part. A rule that ends in `?.../**`, as older tools wrote it, loads without
  the `/**`.
- **Other names.** Outside a web address, `?` and `#` are ordinary characters,
  so `slack/#general/**` matches `slack/#general/msg1` as it always did. A `.`
  or `..` part after the first `?` or `#`, or one written with percent-encoding
  or a backslash anywhere, makes such a name unusable: read as a path or cut at
  the `?` or `#`, it would point to two different places.
- **Long names.** A pattern with many `**` or many `*` against a long name. The
  answer has to come at once.
- **Exact matching.** Action, target, and DID are compared exactly and are case
  sensitive. A DID is never matched by prefix.
- **Load failures.** A missing or wrong `version`, `deny_default: false`, an
  unknown key on a rule or a block, a missing or empty required field, a
  malformed resource pattern. Each denies everything with `malformed rules`
  rather than admitting anything.
- **Empty authority.** No rules, no `rules` key, or a DID with an empty allow
  list all permit nothing.

All six reason strings appear at least once, so no implementation can pass by
stubbing one out. A test asserts that, and that the allow and deny cases are
both well represented, so a port cannot pass by being uniformly strict or
uniformly permissive.

## Precedence when a case surprises you

The order of checks is observable and is part of the contract. A resource that
cannot be normalised reports `invalid resource` even when the DID is unknown,
because the resource is checked first. A rule that matches action and target but
not the resource reports `resource outside scope`, while no action and target
match at all reports `no matching rule`. That distinction is the difference
between "you may not do this" and "you may do this, but not there".

## Changing these

These are a contract between implementations, so a change to an expectation is
a change to the rules matcher's behaviour and needs the same scrutiny as a change to the
code. Adding cases is cheap and welcome. Editing an expectation to make a
failing implementation pass is the wrong direction; work out which side is
wrong first.
