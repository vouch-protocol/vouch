# vouch-core

Canonical Rust implementation of the Vouch Protocol primitives (JCS canonicalization, Ed25519 / ML-DSA / SLH-DSA proofs, `did:key` / Multikey, Data Integrity `eddsa-jcs-2022`, credentials, delegation, and revocation). See [`../README.md`](../README.md) for architecture, WASM, and UniFFI/C-FFI bindings.

## Tests

```sh
cargo test -p vouch-core
```

## Examples

### Verify a credential (`verify_credential`)

Reads a signed Vouch credential JSON file, verifies it against a named issuer (defaulting to the credential's `issuer` DID, or an explicit `[trusted-issuer-did]` argument), and prints the verification result and any refusal reason:

```sh
cargo run --example verify_credential -- credential.json
```

You can also pass an explicit trusted issuer DID to enforce who issued the credential:

```sh
cargo run --example verify_credential -- credential.json did:key:z6MkgAnvkP45uNxwCKeNdt6wrYkEjpYX4f7Nrd8MQqFL8Fbn
```

#### Example output (valid)

```text
issuer: did:key:z6MkgAnvkP45uNxwCKeNdt6wrYkEjpYX4f7Nrd8MQqFL8Fbn
valid:  true
```

#### Example output (refused after tampering one character)

```text
issuer: did:key:z6MkgAnvkP45uNxwCKeNdt6wrYkEjpYX4f7Nrd8MQqFL8Fbn
valid:  false
reason: the signature does not verify
```

#### Example output (refused for untrusted issuer)

```text
issuer: did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH
valid:  false
reason: the issuer is not one of the trusted keys
```
