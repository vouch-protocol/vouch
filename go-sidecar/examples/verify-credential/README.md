# Verify a credential

This example reads a Vouch credential from a JSON file, verifies it with the Go `signer` package, and prints the trusted issuer and refusal reason when the credential does not pass.

Run the commands below from `go-sidecar`. Build the native core once first, then create a credential with the Python CLI and verify it with Go:

```sh
bash build-native.sh && VOUCH_DIR="$PWD/.vouch-example" vouch init -y
VOUCH_DIR="$PWD/.vouch-example" vouch sign '{"action":"read","target":"reports-api","resource":"reports/q3"}' --json > credential.json
go run ./examples/verify-credential credential.json "$(VOUCH_DIR="$PWD/.vouch-example" vouch whoami)" "$ISSUER_MLDSA_MULTIKEY"
```

The third command prints a valid result:

```text
issuer: did:key:z6Mk...
valid:  true
```

Change one character in the credential and run the example again to see the signature refusal:

```sh
python -c 'from pathlib import Path; p=Path("credential.json"); p.with_name("credential-tampered.json").write_text(p.read_text().replace("reports/q3", "reports/q4", 1))'
go run ./examples/verify-credential credential-tampered.json "$(VOUCH_DIR="$PWD/.vouch-example" vouch whoami)" "$ISSUER_MLDSA_MULTIKEY"
```

```text
issuer: did:key:z6Mk...
valid:  false
reason: the signature does not verify
```

A credential carries two proofs by default, one Ed25519 and one ML-DSA, and the verifier requires the ML-DSA one. A `did:key` names only the Ed25519 key, so pass the issuer's ML-DSA public key (its `u...` Multikey, the `#key-2` entry of its DID document) as a third argument:

```sh
go run ./examples/verify-credential credential.json "$ISSUER_DID" "$ISSUER_MLDSA_MULTIKEY"
```

Without it, a credential with an ML-DSA proof is refused with `missing_mldsa_key`. A credential with the Ed25519 proof alone is refused too.

The issuer DID is required so a `did:key` credential is accepted only from the identity you name. `VerifyWithReason` is the reason-bearing form of `signer.VerifyWith`, and the example passes the original JSON bytes to the verifier so strict parsing and signature verification use the same input.
