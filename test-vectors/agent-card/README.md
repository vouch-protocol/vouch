# Agent card vectors

An A2A Agent Card is the page where an agent says what it does and where to call
it. Its `vouchCredential` says who stands behind it. These cases say when that
credential is good for the card. The Python guard (`vouch/guard/a2a.py`) made
them:

```
PYTHONPATH=. python test-vectors/agent-card/generate.py          # write them
PYTHONPATH=. python test-vectors/agent-card/generate.py --check  # are they up to date?
```

Python runs them with `pytest tests/test_guard_extra_vectors.py -k card`.

## cases

`policy`, `now`, `revokedList`, `can`, `answers`, `store`, `expect`, `replay`,
`asked` and `freeNote` are what they are in `guard-decision`. These are new:

| Member | What it is |
|---|---|
| `card` | The card, as the text that was received. |
| `singleUse` | True: the credential counts once, and is held to the shorter lifetime. |
| `notYet` | The SDKs that do not give this answer yet. Report the case as left out there. Such a case has only `allowed`, `reason` and `detail` in its `expect`. |

What a card has to pass, after the checks of any credential:

1. It is the card that was signed: `intent.cardDigest` is the digest of it.
2. Every address where the agent may be called is plain https, for any signer: a
   host in ASCII letters, maybe a port, and then a path. It has no user name, no
   backslash, no `#`, no space and no control character.
   An issuer that the server lists may also name an address on this computer
   (`localhost`, `127.0.0.1`, `::1`), with http.
3. The signer may speak for it. An issuer that the server lists may, and so may a
   trusted root. An agent under a grant from a trusted root may, for the addresses
   that the grants name. Anybody else must be the `did:web` that owns every
   address.

An address counts as one to call when it is in `url`, in an interface, or in a
member that A2A does not have. These members of A2A may point anywhere, since
nobody calls the agent there: `provider`, `documentationUrl`, `iconUrl`,
`capabilities.extensions`, `securitySchemes`, `skills` and `signatures`.

## digests

For each `card`, the `target` and the `digest` that its credential must name. The
target is the address the card speaks for, or else its name.

## unreadable

Texts that are no card, or that can be read in two ways. Each is refused, in any
words. A language that is given the card as an object cannot see the last three:
report them as left out there.
