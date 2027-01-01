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
member that A2A does not have. Some members of A2A may point anywhere, since
nobody calls the agent there: `provider.url`, `documentationUrl`, `iconUrl`, the
`uri` and `params` of an entry of `capabilities.extensions`, `securitySchemes`,
the texts of a skill and `signatures`.

A member may point anywhere only by its exact name (as A2A writes it, or in
snake_case) and at its exact place. So `Signatures`, `capabilities.Extensions`,
`provider.endpoint` and a `skills` inside another member are members that A2A does
not have, and an address in them has to be the signer's.

The `url` of an interface that speaks gRPC may be a host and a port, such as
`grpc.acme.example:443`, as A2A writes it. The interface speaks gRPC when
`protocolBinding` (or `transport`, or the card's `preferredTransport`) is `GRPC`,
and none of them says something else. The host and the port are held to the same
rule as those of an https address: a `did:web` owns port 443 of its host, or the
port that it names itself.

The `tenant` of an interface goes into the path of a call. It has to be one plain
name: letters, digits and `._~!$&'()*+,=-`, and not dots alone.

`a2a-samples.json` holds the sample cards of the A2A specification, 0.3.0 and
1.0.0. Their owner signs them, and they pass.

`a2a-sdk.json` holds two cards as A2A's own Python library writes them, which is
how its server serves a card. In each case `card` is the card a person wrote and
`written` is what the library makes of it. `cardSignedThenWritten` and
`writtenSignedThenWritten` are those two after a credential was put in the
extension and the library wrote the card once more; `credential` is what stands for
the credential there. A credential for `written` is good for the card that is
served, and one for `card` is not.

## The A2A extension

`extension` is the address of the Vouch Protocol A2A extension. A card declares it
when an entry of `capabilities.extensions` has exactly that `uri`. Then:

- Its credential is in that entry's `params.vouchCredential`, and nowhere else. A
  card that declares it twice, or has a `vouchCredential` at the top as well, is
  refused with `credential not readable`. One with no credential in the entry is
  refused with `no credential`.
- `signatures` at the top, when there, is a list of objects, each with the texts
  `protected` and `signature` and maybe an object `header`. Anything else is
  refused with `credential not readable`.
- No number in the card is larger than 2^53 - 1, or smaller than its negative: not
  every program reads such a number the same.
- The digest leaves out the credential in the entry and the top `signatures`, and
  nothing else. An entry with no `params` counts as one with an empty object.

A card that does not declare it follows the older rule: `vouchCredential` is at the
top, and the digest leaves out only that.

## Both signatures under a grant

The last cases in `cases` are cards with both signatures, Ed25519 and ML-DSA, under a
grant with both, and a policy with the real defaults. `mldsa` holds the ML-DSA-44 keys
they were made with. The server pins the company's two keys, and it needs the agent's
two as well: from `trust.keys`, from the DID document of a `did:web`, or from the grant.
A `did:key` names only the Ed25519 one, so the card is refused when neither a pin nor
the grant gives the other. It is refused too when the grant names another key.

## digests

For each `card`, the `target` and the `digest` that its credential must name. The
target is the address the card speaks for, or else its name.

## signing

What signing gives for each `card` when `issuer` signs it, under
`parentCredential` when there is one. `seed` and `publicKey` are the signer's
Ed25519 key, in base64.

- `intent` is what the credential must say.
- `validSeconds` is how long the credential lasts when the caller does not say: 30
  days for a card that declares the extension. Null means the signer's own default.
- `signed` is the card with the credential on it. Here the credential is
  `{"id": "urn:example:credential"}`: put that in place of yours to compare.
- `error` is the message when the card cannot be signed, word for word. Then
  `intent` and `signed` are null.

## unreadable

Texts that are no card, or that can be read in two ways. Each is refused, in any
words. The last ones hold odd JSON in A2A's `signatures`, which the digest leaves
out, so nothing else would show it.
