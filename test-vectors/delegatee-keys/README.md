# Grants that name their agent's keys

A `did:key` holds one public key, an Ed25519 one. An agent signs with a second
key too, an ML-DSA one. So the grant says which second key is the agent's, in
`credentialSubject.intent.delegateeKeys`:

```json
{"delegatee": "did:key:z6Mk...", "delegateeKeys": {"mldsa": "uZg..."}}
```

A server that knows the keys of the company at the start of the chain can then
check every agent below it, with nothing more to set up.

`vector.json` holds these lists:

- `cases`: a request (the credential, the time, the roots, the keys the server
  knows, and the names it knows one by one) and the answer to it. A name that
  starts with `good-` is accepted, and every other case is refused. An answer
  with `namesNotSent` came to a request that left `callersByName` out.
- `lines`: the line `vouch whoami --keys` prints, and what is read from it.
  `null` means that it is refused.
- `names`: a policy, and the DIDs it names one by one.
- `walks`: what one more verified grant adds to the keys a chain names.
- `fleets`: a whole chain, given as a list, and the fleet verifier's answer.
- `tiers`: the strictest tier that a policy asks of an agent in a chain.
- `guards`: a policy, a signed call and the DIDs that the server's own code
  names (`callersByName`), and what a whole guard says. Most are under a job
  card. There the core answers without the names, so a guard that forgets to
  send them allows a call that must be refused. `documents`, where it is
  there, is what the guard's fetch of a DID document gives for each DID. It
  may be anything, an empty object or another DID's document included. An
  answer that is not the agent's own document is refused, also when both of
  the agent's keys are pinned. `bodies` is the text a server sent in place of
  a document: empty, or no JSON at all. `logs` is the same for the log of a did:webvh
  DID. A null log is one whose fetch failed: both pins still count then. A log
  that came and failed its checks is refused, an empty one too, and so is a
  deactivated DID.

The Python reference writes the file (`generate.py`) and replays it in
`tests/test_delegatee_keys_vector.py`. The Rust core replays it in
`core/vouch-core/tests/delegatee_keys_vector.rs`, and Go and TypeScript in
`go-sidecar/signer/delegatee_keys_vector_test.go`,
`go-sidecar/policy/delegatee_keys_test.go` and
`packages/sdk-ts/tests/delegatee-keys.test.ts`.

The other languages take every rule from the Rust core, so they replay
`guards`, where a wrapper can go wrong by itself:

| Language | Test |
|---|---|
| Rust SDK | `core/vouch-core/tests/sdk_delegatee_keys.rs` |
| C++ | `sdks/cpp/test/test_delegatee_keys.cpp` |
| .NET | `sdks/dotnet/VouchCore.Tests/DelegateeKeysTests.cs` |
| Java | `sdks/jvm/src/test/java/com/vouchprotocol/core/DelegateeKeysTest.java` |
| Swift | `sdks/swift/Tests/VouchCoreTests/DelegateeKeysTests.swift` |
