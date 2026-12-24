# DID registry vectors

A domain can publish which of its DIDs it revoked, at
`https://<domain>/.well-known/did-revocations.json`. These cases say where that
list is for a DID, and what a list says. The Python store
(`vouch/status/registry.py`) made them:

```
PYTHONPATH=. python test-vectors/did-registry/generate.py          # write them
PYTHONPATH=. python test-vectors/did-registry/generate.py --check  # are they up to date?
```

Python runs them with `pytest tests/test_guard_extra_vectors.py -k registry`.

## addresses

`did`, and the `answer`:

| `answer` | What to do |
|---|---|
| `ask` | Fetch `url`. |
| `none` | No domain stands behind this DID, so it is on no such list. |
| `refuse` | The DID cannot be read. Nothing is fetched, and the call is refused. |

## lists

| Member | What it is |
|---|---|
| `did` | The DID asked about. It is on the list only when it is there letter for letter. |
| `fetched` | `ok`, `notFound` (the domain answered 404: it has no list), or `failed`. |
| `list` | What was fetched: `text`, or `b64` for bytes that are not text. With `padTo`, add spaces at the end until there are so many bytes. |
| `now` | The time. |
| `revoked` | True, false, or null: the list cannot say, so the call is refused. |
| `notYet` | The SDKs that do not give this answer yet. Report the case as left out there. |

A list is JSON in UTF-8, at most `maxBytes` long and at most 64 deep. It is an
object with the list `revocations`. Each record has `did` (text, not empty),
`revoked_at` (a whole number of seconds since 1970) and `reason` (text). It may
have `revoked_by` (text or null) and `effective_from` (a whole number or null:
the second from which it counts). Other members are left alone. One record that
is not so, a member that is there twice, or a number JSON does not have, and the
whole list says nothing.

## together

A registry with a store of its own that asks the domain too. `own` and `domain`
are what each says: true, false, null when it does not answer, or something that
is no answer. `asked` is who was asked, in order. A yes from its own store is
enough. Anything else that is not a clear no refuses the call.
