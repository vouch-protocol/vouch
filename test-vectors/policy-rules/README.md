# Policy rules decision vectors

The cross-language contract for the policy rules matcher. Every implementation
loads `rules.json`, runs the calls in `cases.json`, and must produce the same verdict,
the same reason string, and the same rule id.

| File | What it is |
|---|---|
| `rules-load.json` | Rules-file load vectors: each case is a file (extension, text) that must load (`ok`) or be refused (`deny_all`), which pins the YAML and JSON dialect the loaders agree on. |
| `rules.json` | The shared rule set. Actions are named after the glob behaviour they exercise, so a failing case names its own cause. |
| `cases.json` | 1348 calls with their expected decisions, and `strict_form`, the words a refusal gives when a call under an except is not in a strict form. |
| `one-form.json` | Web addresses and the one form each is read in, as a call (`resource`) and as a rule (`pattern`); `null` means it is invalid or does not load. |
| `host-letters.json` | The letters and marks a host may hold, and the upper-case ones among them. |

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
when a case is about a different one. `chain`, when a case has it, lists the
DIDs of the caller's delegation chain, root first: the `except` lists of their
blocks hold for the call too. A case without it is about a caller that has no
chain. `rule_id` is checked only when the case
states it, so a case can assert a verdict without pinning which rule produced
it. `under_fence`, when a case states it, is for a grant over the resource: the
id of the entry whose `except` reaches anywhere under it, or `null` for none.
`not_plain`, when a case states it, says whether an `except` refused the call
because its resource is not in a strict form; when it is `true`, the refusal
carries the words in `strict_form` for the server's log. A case carrying its own `rules` object uses that document instead of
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
  control character, a newline, a C1 control character, and anything longer
  than 16384 characters (a rule that long fails to load).
- **Web addresses.** A web address has one form: an optional method word and
  one space, then a scheme of two or more characters, `://` and a host, then an
  optional path, query and fragment (`GET https://api.example/items?page=2`, as
  an HTTP guard writes a request). A method word is a letter, then letters,
  digits, `_` and `-`, such as `GET` or `M-SEARCH`; a rule may write `*` or
  `**` for any method. Any other word before the space makes the text a name.
  The host is a name of letters and marks that Unicode 15.0 has, digits, `.`,
  `-`, `_` and `~`, or an IPv6 address in brackets, then an optional `:` and
  port number; a rule may write `*` in both. For http, https, ws, wss, ftp and
  file that is all, and only `file:` may leave the host empty. A port is a
  number from 1 to 65535. A web address, in a call and in a rule, is read in
  one form: the method word in upper case, the scheme in lower case and the
  port without leading zeros, and
  for http, https, ws, wss, ftp and file also the host's ASCII letters in lower
  case, no `:80`, `:443` or `:21` where that is the scheme's own port, and the
  path, query and fragment written as a web guard signs them. So
  `https://API.example:0443/my report` and `https://api.example/my%20report`
  are one address. For those schemes a host with an upper-case letter outside
  ASCII, such as `Äpi.example`, is refused, and so is a host that ends in a
  number unless it is four numbers from 0 to 255 with no leading zeros: a
  URL reader takes `127.1` and `0x7f.0.0.1` for `127.0.0.1`, so they are
  refused (a rule may write `*` for whole numbers, as in `10.0.0.*`). Any other
  scheme may leave it empty, as in `sqlite:///data/app.db`, or put one plain
  user name before it, as in `ssh://git@github.com/org/repo`. The host is a
  segment of its own, also when it is empty. A `*` there never stands for an
  empty host or reaches across a user name, which must match exactly, and a
  rule's `**` host is a `*:*` and then a `**`, so `GET https://**/b/**` needs a
  host before `b`. The host name and the port are matched apart. A host name
  of `*` alone covers any host name. An IPv6 address in brackets is one whole:
  only `*` or the same address covers it, so `*.*.*.*` does not cover
  `[::ffff:10.0.0.7]`. Otherwise the names are compared label by
  label, between the dots, and a `*` in a label covers one or more characters
  of that label, so `*.example.com` covers `a.example.com` and not
  `a.b.example.com` or `.example.com`. A rule with no port covers only an
  address with no port, and a port of `*` covers any port and no port. The path and the tail, everything from the first `?` or
  `#`, are matched apart: the rule's path segments against the address's, then
  the rule's tail against the address's. A rule with a tail matches it piece by
  piece: a `*` covers one value and stops at `/`, `\`, `&`, `;`, `#` and their
  encoded forms, an empty piece matches only an empty piece, and a `**` at the
  end covers the rest of it. A key the rule's query names, with no `*` in it,
  must come in the address's query as many times as in the rule's, so
  `?user=alice&**` does not cover `?user=alice&user=bob` or
  `?user=alice&%75ser=bob`. In the path, a `*` inside a part stops at `;` and
  `%3B` the same way, so `docs/*.pdf` does not cover `docs/a.txt;.pdf`. A rule
  whose tail is `?**` also covers no tail and
  a tail that starts with `#`, such as a body hash. A rule without a tail whose last segment is `*` or
  `**` covers any tail; any other rule without one matches only addresses with
  no tail. A `/` at the end of the path counts: it leaves an empty last segment,
  which only `**` or an empty rule segment matches, so `/api/**` covers `/api`
  and `/api/`, and `/api/*` covers neither `/api/` nor `/api`. A path of `/`
  alone is the same as none. A `.` or `..` part in the path, as the host or a
  user name, or as any piece of the tail, plain or encoded, makes the address
  unusable (in the tail a piece ends at `/`, `&`, `=`, `;`, `#` and `?`, so
  `?dir=..` and `?x=..&y=.` are refused and `?range=1..5` is fine), and so do a
  control character written as an escape, `%252e`, `%252f` or `%255c`, a
  backslash anywhere, a space
  at the end, any other character in the host (such as `%`, `;` or a space), a
  port that is not a number, and `//`, `%2F`, `%5C`, `%3F` or `%23` in the
  path. `?v=1.2` holds no such part. A rule that ends in `?.../**`, as older
  tools wrote it, loads without the `/**`. A rule written as a web address
  matches only web addresses.
- **Look-alike addresses.** Text that starts like a web address but is not in
  its one form is unusable as a call and fails to load as a rule:
  `https:/host`, `https:///x`, `https:\\host`, two spaces or a no-break space
  after the method word, or a `/` or a space before the scheme. One letter
  before `:/` is a drive, so `C:/reports/q3.txt` and `C://reports?/x` are
  names.
- **Other names.** Outside a web address, `?` and `#` are ordinary characters,
  so `slack/#general/**` matches `slack/#general/msg1` as it always did. A `.`
  or `..` part after the first `?` or `#` (also written `%3F` or `%23`), one
  written with percent-encoding or a backslash anywhere, or a `scheme:/` inside
  the name together with a `.` or `..` part anywhere, makes such a name
  unusable. So does a `scheme:/` followed by a host that holds a `?`, `#`, `@`
  or backslash, plain or encoded, an encoded `/`, or a look-alike slash or `@`
  (U+FF20, U+FE6B) before the next `/`, and a rule written that way fails to
  load, as no name could match it. A scheme there is two or more ASCII letters,
  digits, `+`, `.` and `-`, starting with a letter.
- **Dot parts written another way.** Everywhere, every percent escape is
  decoded first, as UTF-8, and text whose escapes are not UTF-8, such as
  `files/%FF`, is unusable (a rule like that fails to load). A part counts as
  `.` or `..` when it is one up to its first `;`, `?` or `#` once what some
  tools drop at both of its ends is gone: a tab, a space, `+`, U+00A0, U+1680,
  U+2000 to U+200B, U+2028, U+2029, U+202F, U+205F, U+3000, U+FEFF and the
  control characters, as in `..;`, `.. `, ` ..` or `..%20`. It counts too when
  it is one once its escapes are decoded again, as in `..%2500`. The
  look-alikes U+FF0E, U+2024 and U+FE52 count as `.`, U+2025 and U+FE30 as
  `..`, U+FF1B and U+FF1F as `;` and `?`, and
  U+FF0F, U+FF3C, U+2215, U+2044, U+29F8, U+2216, U+FE68, U+00A5 and U+20A9 as
  `/`.
- **Common rules.** `* https://api/**`, `GET https://*.example.com/**`,
  `GET http://localhost:8000/items/*`, `s3://bucket/**`,
  `postgres://db/public.*`, `file:///srv/**`, `sqlite:///data/**`,
  `unix:///var/run/docker.sock`, `postgresql:///mydb`,
  `ssh://git@github.com/org/**`, `slack/#general/**`,
  `GET https://api.example.com/items/*` with `?page=2&size=10` and
  `GET https://api.example.com/oauth?redirect_uri=**` load and match as
  written.
- **Long names.** A pattern with many `**` or many `*` against a long name. The
  answer has to come at once.
- **Except lists.** An allow entry may carry `except`: 1 to 64 patterns,
  each written like `resource` and lying inside it. An except wins over every
  allow. It covers the names it matches and everything under them. It holds for
  every call its own entry's action and target cover, in the caller's block,
  the `*` block, and the block of every DID in the caller's delegation chain
  (`chain`), roots included. A fenced call gets `resource outside scope`, the
  same as any call outside what is allowed.

  Under an except, the resource as sent must be in one of two strict forms,
  and anything else is refused. A path: an optional `/`, then parts of
  letters, digits, `.`, `_` and `-` joined by single `/`, with no `.` or `..`
  part, no part that ends in `.`, no `/` at the end and no `-` at the start.
  Or an https address: an optional method word in upper case, `https://`, a
  host name of two or more lower-case labels (no port, no user name, no IP
  address), a path of such parts or `/` alone, an optional query of letters,
  digits, `. _ ~ = & -` and `%` escapes, and, after a method word, an optional
  `#sha256:` body digest. The cases named `strict:` hold the round-by-round
  bypasses, all refused, and ordinary calls in both forms, allowed.

  An except compares ASCII letters in either case. For a web address it sets
  aside the query, reads every scheme but `file` as one, covers every port
  unless it names one and every method unless it names one (one that names
  `GET` also covers `HEAD`, and one that names any method also covers `POST`,
  which servers may run as another method), and lets a `*`
  that is the first label of a host stand for one label or more. A path is
  also read as a file on the computer (`file:///etc/x` for `/etc/x`) and as an
  address with no scheme on its first part (`https://h.example/x` for
  `h.example/x`), with a number there read as an IPv4 address both the way a
  URL reader and a decimal reader take it.

  An except that is not a list, an empty list, more than 64, an empty or
  overlong pattern, a pattern that does not load, one with a query, one not in
  a strict form (a path, or a web address with a host name, an IPv4 address
  or `*`, each part as above with `*` allowed), one outside its entry or one
  that is all of it stops the rules from loading. These cases are named `except:`, and the ones about loading
  `load:`.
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
