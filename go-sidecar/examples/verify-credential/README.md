# Verify a credential in Go

The Go counterpart of the few lines the Python and TypeScript READMEs show for
checking a credential: read one from a file, call `signer.VerifyWith` with the
issuer you trust, and print whether it is valid and, when it is not, why.

The whole check is one call, with the credential text handed to the verifier so
it decides on exactly the bytes that are in the file:

```go
ok, passport, err := signer.VerifyWith(credential,
	signer.WithTrustedRoot(issuer),   // the one issuer you trust
	signer.WithPublicKey(pub),        // its Ed25519 key (a did:key carries its own)
	signer.WithCredentialText(body),  // decide on the bytes in the file
)
```

A `did:key` is its own key, so `signer.Ed25519FromDIDKey(did)` reads it out of
the DID and nothing has to be fetched. A `did:web` issuer's key lives in its
DID document, which this example does not fetch: pass its key yourself with
`signer.WithPublicKey`, or a fetcher with `signer.WithDIDDocumentFetcher`.

## Run it

From `go-sidecar/`, after `bash build-native.sh` has put the Rust core in `lib/`
(see the [build notes](../../README.md#build)):

```bash
# 1. Make an identity. A did:key: nothing to host, anyone can verify it offline
vouch init -y

# 2. Sign an action with it
vouch sign --json '{"action":"read","target":"reports-api","resource":"reports/q3"}' > credential.json

# 3. Verify it: trust that one issuer (`vouch whoami` prints the DID it signs with)
go run ./examples/verify-credential -issuer "$(vouch whoami)" credential.json
```

The third command prints the credential as accepted:

```
VALID: the credential verifies, and its issuer is the one you trust
  issuer:  did:key:z6Mk...
  subject: did:key:z6Mk...
  allows:  read reports-api reports/q3
  valid:   2026-12-27T10:24:31Z to 2026-12-27T10:29:31Z
```

It exits 0 when the credential verifies and 1 when it is refused, so a script
can read the answer from the exit code. `-quiet` prints nothing when the
credential is valid.

## Change one character and it is refused

The signature covers the credential, so any edit makes the verifier refuse it.
Copy the file, change one character of the intent, and run the same command:

```bash
sed 's|reports/q3|reports/q4|' credential.json > tampered.json
go run ./examples/verify-credential -issuer "$(vouch whoami)" tampered.json
```

```
REFUSED: the credential is not accepted
  reason: the signature does not verify
  next:   The signature does not match the credential: it was changed after signing, or signed
          with another key. Send the credential exactly as it was signed, with the issuer's current key.
  you trusted: did:key:z6Mk...
```

The reason is the verifier's own text, the same in every Vouch Protocol SDK.
`-issuer` is the other half of the answer: name a DID that is not the one that
signed the credential and it is refused as well, however well the signature
itself checks out.

## Flags

| Flag | Meaning |
|---|---|
| `-issuer DID` | The one issuer to trust, as the `did:key` that signed the credential. Required |
| `-quiet` | Print nothing when the credential is valid |
| `FILE` | The credential to check, as `vouch sign` wrote it |

`-issuer` takes a `did:key` because the example reads that key from the DID
itself. Given any other DID, a `did:web` domain, it stops with
`error: no key to check the signature with` and exit status 2: a `did:web`
key has to be passed in with `signer.WithPublicKey` or fetched with
`signer.WithDIDDocumentFetcher`, as shown above.
