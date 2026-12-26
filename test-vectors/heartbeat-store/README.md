# Heartbeat store vectors

The store a validator writes its state through. It has two methods:

```
read(keys)            -> {key: (text, version)} or absent
commit(seen, writes)  -> ok | changed | full
```

`cases.json` is written from the rules below, because Python's own store has
other methods. Every store a language ships, and every
store a developer writes (Redis, SQL), must give these answers. Python plays
them on a second store written apart from the generator, with
`pytest tests/test_heartbeat_vectors.py`.

## The rules

- A record is absent from its `keepUntil` on (`now >= keepUntil`).
- A version is an opaque token. Only "the same" or "not the same" counts. A
  store never gives the same version twice for one key, also after the record
  was removed or ran out and was written again.
- A commit is all or nothing. If any key in `seen` no longer has the version
  that was read, the answer is `changed` and nothing is written.
- A write with a `null` value removes the record.
- Records with a `dropAfter` share one `limit`. A record with no `dropAfter`
  (a listed agent) takes no place and is never let go.
- When a commit would go over the limit, the record whose `dropAfter` passed
  longest ago is let go first. A record may be let go from its `dropAfter` on
  (`now >= dropAfter`). A record whose `dropAfter` has not come, or one
  written in the same commit, is never let go. If that does not make enough
  room, the answer is `full` and nothing changes.
- The store has no rules of its own about what a record means. The
  validator decides each `dropAfter`. With `lapseRequiresReset` in
  `enforce` mode, a lapsed or broken session is written with a `dropAfter`
  of `null`, so the store never lets it go, and it stays until the
  operator's reset. The validator counts such records itself, and refuses
  new sessions (`too_many_sessions`) when they fill their share of the room.
- `keepUntil`, `dropAfter` and `now` are Unix times in seconds. Some are
  written with a fraction (`2000.0`); compare them as numbers.
- The `journal` lines of a write are for a file store. A memory store keeps
  none.

## The shape of a case

```json
{ "name": "make_room", "what": "...", "limit": 2, "steps": [
  { "do": "read", "now": 1000, "keys": ["a"], "expect": { "a": null } },
  { "do": "commit", "now": 1000, "seen": { "a": 0 },
    "writes": [ { "key": "a", "value": "1", "keepUntil": null, "dropAfter": 1100, "journal": [] } ],
    "expect": "ok" }
] }
```

A read step's `expect` gives the text of each key, or `null` when it is
absent. In a commit's `seen`, a number is the version that the read step with
that number (counted from 0 in the case) gave for the key. `null` means the
key was read as absent.
