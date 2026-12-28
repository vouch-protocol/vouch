# Identity file vectors

How a saved Vouch Protocol identity is opened, read, written and sealed, the
same in every language. The Python reference made `vector.json`:

```
PYTHONPATH=. python test-vectors/identity-file/generate.py            # write it
PYTHONPATH=. python test-vectors/identity-file/generate.py --check    # is it up to date?
PYTHONPATH=. python test-vectors/identity-file/generate.py --new-keys # also make new saved files
```

A run makes no new keys: the saved files are kept in the vector, under `bases`.

| Language | Command |
|---|---|
| Python | `pytest tests/test_identity_vectors.py` |
| Rust core | `cargo test --test interop_identity_file` |

Each case is one call of `vouch_identity_rules`, with `fn` set to the name of
the list it is in. Binary values are standard base64.

## The keys, K

```
{"did", "ed25519Seed", "ed25519PublicKey",
 "mldsa44SecretKey"?, "mldsa44PublicKey"?, "slhdsa128SecretKey"?, "slhdsa128PublicKey"?,
 "other"?: [rows of key types this release does not know, as they were saved]}
```

A member with nothing in it is left out. Public keys are the raw key bytes, not
a Multikey. A saved ML-DSA-44 key written under the retired multicodec gives the
same bytes.

## openFile

`{"fn": "openFile", "textB64", "did", "passphrase"}`. `textB64` is the bytes of
the case's `file`:

| `file` | The bytes |
|---|---|
| `{"base"}` | the text of that base, as UTF-8 |
| `{"base", "at", "cut", "put", "putTimes"?}` | the base's UTF-8 bytes with `cut` bytes from byte `at` replaced by `put` (UTF-8), written `putTimes` times (default 1) |
| `{"b64"}` | these bytes, which are not UTF-8 |

`expect` is the answer: `{"keys": K, "locked": true or false}`, or
`{"problem": {"kind", "text"}}`. The kinds:

| Kind | When |
|---|---|
| `locked` | the file is locked and no passphrase was given. An empty passphrase counts as none |
| `password` | the passphrase does not open it, or a passphrase was given for a file that is not locked |
| `damaged` | anything else is wrong with the file |
| `other` | the file names another DID than `did`. This is checked right after the text is read as JSON, before anything else |

`text` is Python's, word for word. The passphrase is used as its UTF-8 bytes,
with no change of Unicode form or letter case.

What the host does stays with the host: finding the file, refusing a link, and
the owner-only rule. The core sees bytes.

Bases: `unlocked`, `locked` and `locked-unicode` are the Python files of
packages/sdk-ts/tests/fixtures/keystore. `*-slh` hold an Ed25519 and an
SLH-DSA key; `*-both` hold all three; `locked-slh` has a passphrase outside
ASCII. `ts-*` and `legacy-ts-*` were saved by TypeScript, `go-*` by the Go
sidecar's tests. `other-slh-public` is a spare public key, not a file.

## fileName

`{"fn": "fileName", "did"}` gives `{"name"}`: every character outside
`A-Z a-z 0-9 . _ -` becomes one hyphen (one per character, also above U+FFFF),
dots are taken off both ends, and `.json` is added. When nothing is left it is
refused: `errorStarts` gives the first words of the error.

## readKeyFile and writeKeyFile

Each case gives the key file as `text`. The request carries it as base64, as
`openFile` does: `{"fn": "readKeyFile", "textB64"}`, the UTF-8 bytes of `text`
in standard base64. It gives `{"keys": K}` or the error `error`, word for word.
`{"fn": "writeKeyFile", "keys": K}` gives `{"text"}`, byte for byte, or the
error. A key file holds no unknown keys. An error names an unknown member only
when the name is short and plain (at most 20 letters, digits, `_`, `-` or
`@`): any other name could be a key put in the wrong place, so the error then
lists the members a key file takes.

## sealFile

`{"fn": "sealFile", "keys": K, "passphrase"}` gives `{"text"}`. The salt and
nonces are new each time, so `expect` has:

- `form`: the file read as JSON, with the salt, the nonces and the ciphertexts
  set to null. The sealed text must read as exactly this, apart from those.
- `opens`: what `openFile` gives for the sealed text with the same passphrase
  and the DID of K.
- `refused: true`: there is no passphrase, so nothing is written. The words are
  the core's own.

`scryptSettings` are the settings every sealed file uses. Every nonce in one
file is different from the others.

## bindings

What a sealed post-quantum key row is bound to, as the bytes of `hex`, from
the DID, the slot, the algorithm and the public key in `in`.
