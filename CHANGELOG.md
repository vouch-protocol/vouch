# Changelog

All notable changes to Vouch Protocol will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- A test revocation registry at `https://revocation.vouch-protocol.com`, so anyone can try
  revocation against a live host. It is a test registry: its lists cover only the test
  identities on that host and never any real credential. Anyone can mint a credential its
  issuer signs, so the host and its DIDs must never be trusted by domain: no org or domain
  trust rule should cover `vouch-protocol.com` subdomains.
  - Ready-made samples with known outcomes: `credential-good` and `credential-revoked` on a fixed
    status list (indexes 1 and 3 revoked, valid 7 days and signed again daily), and three test
    agents on a DID-level list at `/.well-known/did-revocations.json` (one revoked, one revoked
    from 2030-01-01, one clear). These three are the only agents on the host.
  - A live API: `POST /api/credentials` mints a 72-hour credential on the week's live status list
    and returns a revoke token, and `POST /api/credentials/revoke` sets its bit and signs the list
    again at once. Each address may make 20 mints and 60 revocations an hour (an IPv6 /64 counts
    as one address), counted atomically in a Durable Object, and at most 500 credentials are
    minted an hour across everyone.
  - An index for people at `/` and for programs at `/index.json`.
  - The registry is a Cloudflare Worker with a Durable Object (`revocation-registry-worker/`).
    Every key is derived from one Worker secret, the canonical core (WASM) signs every document,
    and every status list is read back with the core's `checkCredentialStatus` before it is
    served. Each signed list keeps the key that signed it, so after the secret is rotated the
    next request gets a list signed with the new key. Lists and samples start 5 minutes early,
    for verifiers whose clocks run a little behind.
  - A hands-on walk-through, `examples/04_enterprise/04_revocation_registry.py`: verify the
    samples, check the test agents, then mint, verify, revoke and verify a live credential. With
    `--offline` it runs against an in-process stand-in. It never follows a redirect, and if the
    host cannot be reached it says so in one line and suggests `--offline`.
  - A weekly live check (`.github/workflows/revocation-registry-live.yml`,
    `scripts/revocation_registry_check.py`) that pins the registry's key.
- `did:webvh` v1.0 ([DIF specification](https://identity.foundation/didwebvh/v1.0/)). A
  `did:webvh` DID is a `did:web` DID plus a verifiable history of its key changes: the DID
  document is a signed, hash-chained log (`did.jsonl`), and the latest entry's `state` is the
  DID document. Every language reads the log the same way, checks every entry, and refuses
  the whole log when any entry is invalid. Supported: `did:webvh:1.0` logs with
  `eddsa-jcs-2022` log proofs, the full DID syntax (ASCII domains, a port, path segments),
  pre-rotation, version queries by `versionId`, `versionTime` or `versionNumber`, and a
  record of the highest version seen per DID, so a log served later rolled back or forked is
  refused. Credentials from a `did:webvh` issuer verify with the key the latest state lists
  under `assertionMethod`; a state that lists an ML-DSA-44 assertion key makes the
  post-quantum proof required. A `did:webvh` trusted root
  is the exact DID. Refusals carry a stable code (`invalidDid`, `notFound`, `unsupported`,
  `deactivated`, `tooLarge`, `timeout`, `fetchFailed`) and a fixed text, and the log line
  number when one entry is at fault. Shared vectors: `test-vectors/did-webvh/vector.json`
  (parse, URL and log cases) with the DIF test suite logs under `test-vectors/did-webvh/suite/`.
  - Python: `vouch.did_webvh` (`parse_did_webvh`, `did_webvh_to_url`, `verify_did_webvh_log`,
    `resolve_did_webvh`, `resolve_did_webvh_sync`, `create_log`, `WebvhLimits`,
    `MemoryVersionRecord`, `DEFAULT_RECORD`, `DIDWebVHError`). `Verifier`, `AsyncVerifier`,
    `vouch.verify`, delegation chains, status list and revocation checks and the Hasura webhook
    resolve `did:webvh` issuers. The robotics handshake reads the `did:webvh` domain for its
    domain trust policy; it does not fetch the log. The verifiers keep a record of
    the highest version seen per DID by default (`did_webvh_record=` for your own, or `False`
    for none; trusted roots are always kept), take `did_log_fetcher=` to hand over the log,
    and reuse a checked state for up to five minutes or the log's `ttl`.
    `resolve_did_webvh(_sync)` take `fetch=`. `vouch trust` and `trusted_roots` accept a
    `did:webvh` DID.
  - Creating a `did:webvh` DID: `did_webvh.create_log(key, domain, path=None, now=None)`
    writes the first log entry for an Ed25519 key, and `vouch init --webvh DOMAIN` makes a
    new identity with it; `vouch did-log` writes the `did.jsonl` to host. Shared `create`
    vectors and an example log (`test-vectors/did-webvh/example.jsonl`) fix the output byte
    for byte.
  - TypeScript: `parseDidWebvh`, `didWebvhToUrl`, `isDidWebvh`, `verifyDidWebvhLog`,
    `resolveDidWebvh`, `resolveDidWebvhDocument`, `webvhLimits`, `MemoryVersionRecord` and
    `DidWebvhError`. `verify` and `Verifier` take `fetchDidLog` for the log fetcher; status
    lists and trusted roots resolve `did:webvh` issuers.
  - Go: `ParseDIDWebVH`, `DIDWebVHLogURL`, `VerifyDIDWebVHLog` (offline) and
    `ResolveDIDWebVH`. `VerifyWith` takes `WithDIDLogFetcher` and `WithDIDWebVHVersionRecord`;
    nothing is fetched unless a fetcher is given. Delegation chains and trusted roots resolve
    `did:webvh` issuers.
  - Rust core: `vouch_core::did_webvh` (`parse`, `log_url`, `verify_log`, and JSON-in,
    JSON-out helpers). The core never fetches; the caller hands it the log.
  - Bindings: C ABI `vouch_parse_did_webvh`, `vouch_verify_did_webvh_log` and
    `vouch_verify_with_did_webvh_log`; WASM `parseDidWebvh`, `verifyDidWebvhLog` and
    `verifyWithDidWebvhLog`; .NET `ParseDidWebvh`, `VerifyDidWebvhLog` and
    `VerifyWithDidWebvhLog`; JVM `parseDidWebvh`, `verifyDidWebvhLog` and
    `verifyWithDidWebvhLog`; Swift `parseDidWebvh`, `verifyDidWebvhLog` and
    `verifyWithDidWebvhLog`; C++ `parse_did_webvh`, `verify_did_webvh_log` and
    `verify_with_did_webvh_log`.
  - Command line: `vouch verify` checks `did:webvh` credentials. On the machine that made the
    identity with `vouch init --webvh`, it uses the hosted log when it can fetch one and the
    log saved beside the identity when nothing is hosted yet, and it says which it used.
    `vouch verify cred.json --did-log did.jsonl` (repeatable) checks against a log file that
    is not hosted yet. When no log can be read, the message names the URL the log must be
    hosted at and the ways to fix it. When a log file does not verify, it says why.
  - `vouch trust example.com` says that a `did:webvh` issuer is trusted by its exact DID.
  - Spec: a `did:webvh` section in the v1.7 draft specification (Section 6.1.3).

### Changed

- `vouch init --webvh` makes an Ed25519 identity whose log lists `#key-1` only. A
  post-quantum key is added with a later log entry, which other did:webvh tools can write.
  Running it again for the same log URL, however it is spelled (`example.com`, `EXAMPLE.com`,
  `example.com:443`, `example.com/`), keeps the existing identity and prints the log URL.
  `%XX` escapes in `--webvh` are refused, and a non-ASCII domain gets a hint to write it in its
  A-label (`xn--`) form.
- A verifier that sees a `did:webvh` log ending in a deactivation records that version, so the
  copy of the log from before the deactivation is refused afterwards. A record object you
  supply and share between servers keeps the higher version on `put` (compare, then set), and
  the library re-reads the record just before it puts and never moves it back.
- `AsyncVerifier` resolves `did:webvh` the same way as the synchronous verifier: a state is
  kept only while the record has seen nothing newer, and logs from your own fetcher are
  checked every time.
- `WebvhLimits`: every limit is a whole number from 1 to 2**53 - 1. `max_bytes` may go up to
  5 MiB, `max_line_bytes` may be raised too (a line is never longer than the log), and the
  other limits cannot go past their defaults.

### Upgrading

- A `did:webvh` issuer that could not be resolved before now resolves, wherever DID
  resolution is on. A `did:webvh` trusted root is the exact DID, never a domain.
- The Go verifier fetches no log unless you pass `WithDIDLogFetcher`.

## [3.3.0] - 2026-12-01

This release makes the first run work as the docs describe, with nothing hosted. It ships as
`vouch-protocol` 3.3.0 and `vouch-mcp` 3.3.0 on PyPI, `@vouch-protocol-official/sdk` 4.3.0 on npm,
and the Go sidecar 0.3.0. The upgrade notes are under "Upgrading" below.

### Added

- `vouch whoami` prints the DID of the saved identity on one line, ready to hand to
  `vouch delegate --to` on another machine. `vouch whoami --did <DID>` checks that identity is
  saved and prints it.
- `vouch did-document` prints the DID document a did:web identity hosts at
  `https://<domain>/.well-known/did.json`, or writes it with `--out did.json`. It lists the
  Ed25519 signing key, and `--post-quantum` adds the post-quantum key for an identity that
  signs with both proofs.
- `vouch.autosign.identity_problem()` returns the reason `protect()` and `autosign()` could not
  find an identity to sign as (none saved: "no identity is saved: run `vouch init`", several
  saved and none named, a locked identity with no passphrase set, a damaged identity file, a
  did:key in `VOUCH_DID` that is not the key in `VOUCH_PRIVATE_KEY`), or `None` when an
  identity was found.
- `vouch onboard --post-quantum` lists the identity's post-quantum key (`#key-2`) in the
  `did.json` it writes, the sidecar commands it prints then carry `--hybrid`, and the
  verifier it generates (Python, TypeScript or Go) carries the same ML-DSA-44 public key and
  checks both proofs.
- `CredentialGate` and `VouchGate` take `mldsa44_keys={did: ML-DSA-44 public key}` for
  issuers that sign with both proofs. A credential from a listed issuer must carry the
  post-quantum proof, and it is checked with that key.
- `examples/run_all.sh` runs every Python example with a time limit and a temporary home
  folder, and `.github/workflows/examples.yml` runs it in CI. The few examples that need a
  server or network are skipped by name, each with its reason, and still checked for syntax.
  An example that stops only because an optional module is not installed is reported as
  skipped with the module's name; `VOUCH_EXAMPLES_STRICT=1` (set in CI) counts it as a failure.

### Changed

- TypeScript SDK: post-quantum support is included. `@noble/post-quantum` is now a regular
  dependency, so hybrid credentials sign and verify with no extra install, and a chain
  whose issuer publishes an ML-DSA-44 key verifies out of the box.
- `vouch init` without `--domain` makes a did:key identity, its DID made from the key the
  same way `vouch.Agent()` makes it. The DID carries its own public key, so what it signs
  verifies offline with nothing hosted, and a fresh `vouch init` goes straight on to
  `vouch sign`, `vouch delegate`, `vouch verify` and the sidecar. Running it again keeps the
  saved identity. `vouch init --domain example.org` makes `did:web:example.org` as before,
  and now says where its DID document is served and how to make it.
- `vouch init --add-post-quantum-key` with no `--did` adds the key to the only saved identity.
- `vouch.Agent()` with a password (or `VOUCH_KEY_PASSWORD`) saves its identity to the
  encrypted file store in `~/.vouch/keys` when the OS keyring is not usable, as its docstring
  describes, so the CLI and the sidecars find it.
- `vouch verify` reads the key of a did:web identity saved in your local keystore, for the
  credential's issuer and for the issuers of its grants, and says so: "Key from your local
  keystore for <DID>; other machines resolve it from <URL>". When no key can be found, the
  refusal names the DID and the fix: host the DID document (`vouch did-document`), use a
  did:key identity, or pass `--key`. A grant chain that ends at a root you have not trusted
  names that root: run `vouch trust <root DID>`.
- The untrusted-root refusal of `vouch.verify` and the TypeScript `verify` names the chain's
  root DID: "the chain's starting point is not trusted: run `vouch trust <root DID>`", with
  "(it is not one of the trusted roots)" added when trusted roots were given. The reason codes
  are unchanged, and `untrusted_root_reason()` / `untrustedRootReason()` build the text.
- `vouch init --env` prints the saved identity's key as environment variables, creating and
  saving an identity first when there is none. It never makes a second key for a DID.
- `vouch sign` and `vouch delegate` warn when the key from the environment or `--key` differs
  from the key saved for the same DID.
- With several saved identities, every command (CLI, `protect()`, `autosign()` and the
  sidecars) asks for `--did` or `VOUCH_DID` and lists the identities, with no menu and no
  traceback. `VOUCH_KEY_PASSPHRASE` and `VOUCH_KEY_PASSWORD` are both read everywhere, and
  `VOUCH_KEY_PASSPHRASE` wins when both are set.
- The Go and TypeScript sidecars read `VOUCH_DID` to name the saved identity (and the DID of
  `VOUCH_ED25519_SEED`) when `--did` is not given, as the Python sidecar does. `VOUCH_PRIVATE_KEY`
  is read by the Python sidecar only, and the other two refuse it with a message that says what
  to use instead.
- `vouch init --domain` checks the domain the way `vouch trust` does (a lower-case host, with
  optional path segments, no scheme and no `did:`) and says what is wrong. A port is written the
  did:web way: `--domain agent.example.org:8443` makes `did:web:agent.example.org%3A8443`, the
  DID `vouch trust agent.example.org:8443` saves. `localhost` (and any `*.localhost` name) is
  refused, since verifiers elsewhere cannot fetch its DID document.
- `protect()` and `autosign()` sign nothing and log the reason when the saved identity is
  ambiguous, locked or damaged. `current_credential()` is `None` after a call that could not
  be signed.
- The MCP `sign` tool, when a call is refused for lack of rules, answers with a `fix` that
  names `VOUCH_RULES` and gives a minimal JSON rules file. A YAML rules file without PyYAML
  says "YAML rules need PyYAML: pip install pyyaml". A rules file with no rules for the server's
  DID gives a `fix` that names that DID and the entry to add.
- `vouch onboard` writes a `did.json` that lists the Ed25519 key (`#key-1`) only, and its
  sidecar commands match. The post-quantum key (`#key-2`) is listed with `--post-quantum`.
- `Signer` and `Signer.from_backend`, `resolve_signer()` (and so `protect()`), `vouch sign` and
  `vouch delegate` refuse a did:key DID with a key that is not the one it names, and say which
  did:key the key has: "<DID> is the did:key of a different key; this key's did:key is <DID>".
  `resolve_signer()` then signs nothing and never falls back to a saved identity.
- `vouch init` prints a `protect()` example that runs as printed. With several identities saved,
  it names the new one with `--did` in the commands it suggests, and says to set `VOUCH_DID` for
  `protect()`.
- `generate_identity()` with no domain returns a did:key identity.
- `trust_check` reads the key of a did:key issuer from the DID, offline, as `vouch.verify` does.
- `vouch git init` says commits show Verified on GitHub once the signing key is uploaded there.

### Upgrading

- `vouch init` without `--domain` now makes a did:key identity. Pass `--domain example.org`
  for a did:web identity. Identities already saved keep their DIDs.
- `vouch onboard` lists the post-quantum key (`#key-2`) in `did.json` only with
  `--post-quantum`. Add the flag to keep listing it, and start the sidecar with `--hybrid`
  (the printed command has it).
- `protect()` and `autosign()` sign nothing when the saved identity is ambiguous (several
  saved and `VOUCH_DID` unset) or locked (no `VOUCH_KEY_PASSPHRASE`). Set `VOUCH_DID` or the
  passphrase, and check `vouch.autosign.identity_problem()` to see why a call went unsigned.
- `generate_identity()` with no domain returns a did:key identity. Pass the domain to get a
  did:web identity as before.
- A `Signer` for a did:key DID needs that DID's own key. Code that built one with another key
  gets a `ValueError`; to make a forged credential for a test, sign with the other key's own DID
  and edit the result.
- `REASON_UNTRUSTED_START` and `REASON_START_NOT_LISTED` (Python and TypeScript) read
  "<root DID>" where a refusal names the chain's root. Compare against
  `untrusted_root_reason(root, roots_given=...)` (`untrustedRootReason(root, rootsGiven)` in
  TypeScript), or check that the reason starts with "the chain's starting point is not trusted".

## [3.2.0] - 2026-11-30

This release makes delegation chains flat. It ships as `vouch-protocol` 3.2.0 and `vouch-mcp` 3.2.0
on PyPI, `@vouch-protocol-official/sdk` 4.2.0 and `@vouch-protocol-official/core-wasm` 3.2.0 on npm,
`vouch-core` and `vouch-core-uniffi` 3.2.0 on crates.io, and the .NET package `VouchProtocol.Core`
3.2.0. The upgrade notes are under "Upgrading" below.

### Added

- Flat delegation chains. A grant made by a delegatee names its parent by a SHA-256
  digest (`credentialSubject.parentGrantDigest`) instead of copying the chain above it,
  and the delegatee receives the grant chain, a list of grants with the root first. A
  credential's chain grows by one grant per step, and every grant is tied to its exact
  parent. Chains built the older nested way keep verifying, and each embedded chain
  agrees with the credential's own chain. A grant that does not match its parent is
  refused with `delegation_parent_mismatch`.
  - Python: `vouch.grant_digest`, `vouch.grant_chain`, `Agent.delegate(..., parent_credential=)`,
    and `parent_credential=` on sign (a grant or a grant chain). The verification passport
    carries `parent_grant_digest` for a sub-grant.
  - CLI: `vouch delegate --to DID --action A --resource R [--target T] [--parent FILE]
    [--valid-for D] [--out FILE]` and `vouch sign --json INTENT --parent FILE`. `vouch verify`
    on a sub-grant prints "This is a sub-grant: verify it with its grant chain." and returns
    `parent_grant_digest`.
  - TypeScript: `grantDigest`, `grantChain`, and `parentCredential` (a grant or an array).
    The passport carries `parentGrantDigest` for a sub-grant.
  - Go: `GrantDigest`, `GrantChain` and `SignOptions.ParentChain`. The passport carries
    `ParentGrantDigest` for a sub-grant.
  - MCP: the `delegate` tool takes an optional `parent` and returns the grant chain to hand on.
  - Rust core: `vouch_core::grant_chain` (`grant_digest`, `grant_chain`, `parent_grants`,
    `chain_binding_problem`, `presented_chain_problem`). The core's chain check applies the
    binding rule before any key is looked up, so every binding that verifies through the
    core gets it.
  - C ABI: `vouch_grant_digest`, `vouch_presented_chain_problem`, `vouch_verify_delegated_chain`
    and `vouch_fleet_revocation_candidates` (C and C++: `grant_digest` and
    `presented_chain_problem` in `vouch.hpp`).
  - WASM: `grantDigest`. UniFFI: `grant_digest`, `presented_chain_problem`,
    `verify_delegated_chain` and `fleet_revocation_candidates`.
  - .NET, JVM and Swift: `Vouch.GrantDigest` / `Vouch.grantDigest` and
    `PresentedChainProblem` / `presentedChainProblem`. Their fleet verifiers now run the
    core's check, so a fleet gives the same answer in every language.
  - Fleet chains (credentials presented one by one, root first): each credential is checked
    against its neighbour before any credential is verified. Every entry must be a JSON
    object. The first credential carries no `parentGrantDigest` and no non-empty
    `delegationChain`, and each later one carries the digest of the one before it (or, in
    the older nested form, ends its chain with the credential before it). A mismatch is
    refused as `credential {i}: delegation_parent_mismatch`, and a binding field of the
    wrong type as `credential {i}: malformed_delegation`. Python, TypeScript, Go and the
    .NET, JVM and Swift fleet verifiers apply it.
  - A credential's own binding fields are checked wherever it is verified: a
    `parentGrantDigest` that is not a string, a `delegationChain` that is not a list, or a
    digest together with a non-empty `delegationChain` is `malformed_delegation`.
  - Shared vectors: `test-vectors/delegation-chain/flat.json`.

### Changed

- Go: `VerifyDelegatedChain` checks each credential's status list by default, the way the
  Python fleet does. Give it the lists with `StatusFetcher`, or turn the check off with
  `WithoutStatusCheck`. With neither, a credential that carries `credentialStatus` is refused.
- Every fleet verifier reads an issuer given as an object by its `id`, and the first entry of
  an issuer list.
- Python: `Credential.delegation_chain` and `trifecta.capabilities_from_credential` read each
  link's values from its signed grant, so a link's `intent` is the grant's own intent.
  `Credential.verify` takes `trusted_roots`.

### Upgrading

- Delegation chains are flat. A grant handed on alone as a sub-grant is refused at
  signing ("this grant names a parent grant; pass the whole grant chain"). Pass the
  grant chain, a list of grants with the root first: `parent_credential=chain` in
  Python, `parentCredential: chain` in TypeScript, `SignOptions.ParentChain` in Go.
  `vouch delegate --parent chain.json --out sub-chain.json` writes one. A single root
  grant, and chains built the older nested way, still work as before.
- Verifying nested chains. A chain built the older nested way verifies when each grant's
  embedded chain matches the links before it in the credential. Verifiers read
  both forms with no change. Upgrade signers and verifiers together: a sub-grant made
  by a newer signer carries `parentGrantDigest`, which the newer verifiers read.
- Fleets. Credentials presented one by one, root first, are checked for their
  `parentGrantDigest` or embedded chain before any credential is verified (see Added). A fleet
  that presents sub-grants passes them in order, each right after the credential it was
  made under.

## [3.1.0] - 2026-11-30

This release makes verification stricter and the same in every language. It ships as
`vouch-protocol` 3.1.0 and `vouch-mcp` 3.1.0 on PyPI, `@vouch-protocol-official/sdk` 4.1.0,
`@vouch-protocol-official/core-wasm` 3.1.0 and `@vouch-protocol-official/mcp` 3.1.0 on npm,
`vouch-core` and `vouch-core-uniffi` 3.1.0 on crates.io, and the .NET package
`VouchProtocol.Core` 3.1.0. The C library and the Swift package follow in a later build.
Before this, on npm, the SDK 4.0.0 and core-wasm 3.0.1 carried the keystore, recovery,
sidecar and canonical-form changes below for TypeScript and the browser. The upgrade notes
are under "Upgrading" below.

### Changed

- Verification is stricter by default, the same way in Python, TypeScript, Go and
  the Rust core (with its WASM, C, .NET, JVM and Swift bindings):
  - A verifier never reports a credential valid without checking its proof.
    Called without a key, it finds the issuer's key itself (a did:key directly, a
    did:web through its DID document), and otherwise refuses: "no key to check the
    signature with". `Verifier.check_structure_only` (TypeScript
    `Verifier.checkStructureOnly`) checks only shape and dates, and never says who
    made a credential. Python's answer carries `.reason`.
  - Every proof, each member of a proof set included, must be made for
    `assertionMethod` by a verification method of the issuer's DID. For a did:web
    issuer, the DID document's `id` and the method's `controller` must be that DID
    and the method must be listed under `assertionMethod`. The key used is the one
    the proof names.
  - Python and TypeScript check `credentialStatus` by default. The status list
    must be signed by the credential's issuer, be current and follow the strict
    BitstringStatusList profile, or the credential is refused with
    `status_unavailable`; a set bit refuses it with `revoked` or `suspended`.
    `check_status=False` (`checkStatus: false`) turns the check off. Delegation
    grants that carry `credentialStatus` are checked the same way.
  - A credential that carries a delegation chain needs the chain's trusted
    starting points: `vouch trust yourcompany.com` once, then `vouch verify
    credential.json`; or `vouch.verify(credential, trusted_roots=["yourcompany.com"])`,
    TypeScript `{ trustedRoots: ["yourcompany.com"] }`, Go
    `signer.VerifyWith(cred, signer.WithTrustedRoots("yourcompany.com"))`, and
    `VOUCH_TRUSTED_ROOTS` for services. A bare domain means its did:web. With none,
    the credential is refused: "the chain's starting point is not trusted: run
    `vouch trust yourcompany.com`".
  - There is no fixed depth limit on delegation chains. An encoded chain larger
    than 1 MiB is refused before any signature is checked
    (`verifier_budget_exceeded`).
  - Narrowing is checked on every dimension the same way: a dimension written as
    `null` or with the wrong type is refused, a malformed parent bound refuses the
    step, a child resource with a `.` or `..` segment, a backslash, `%2F`, `%5C` or
    a control character is refused, and a rate can never allow a burst the parent
    forbids (`cl <= pl` and `cl * ceil(pw / cw) <= pl`). The verified passport's
    chain links come from the signed grants.
  - `vouchVersion` must be present and supported, `intent.resource` must be a
    non-empty string, and both validity bounds must be present, in order.
  - Every protocol time follows one strict grammar (`vouch.timefmt`), a `now`
    without a time zone is refused, and the clock skew must be 0 to 120 seconds.
  - Ed25519 is checked strictly: a public key or signature `R` that is not
    canonical or has small order is refused. Base58 input longer than 8,192
    characters, private-key codecs as public keys and wrong key lengths are
    refused, and a `proofValue` must decode to exactly 64 bytes (Ed25519, `z`) or
    2,420 bytes (ML-DSA-44, `u`, canonical base64url without padding).
  - A credential must carry its post-quantum proof when the caller supplies the
    issuer's ML-DSA-44 key (that key applies to the credential itself) or
    requires the post-quantum profile, or when the issuer's DID document
    publishes an ML-DSA-44 key; a classical proof alone is then refused. A
    delegation grant needs its post-quantum proof when the post-quantum profile
    is required or the grant issuer's own ML-DSA-44 key is known. The earlier
    composite `hybrid-eddsa-mldsa44-jcs-2026` proof still verifies with the
    ML-DSA-44 key.
- Replay protection is on by default. Vouch Protocol remembers every short-lived credential it accepts until it expires, so it can never be used twice. If you run more than one server, give them one shared store. Python's
  `Verifier`, `AsyncVerifier` and `vouch.verify`, the TypeScript `Verifier` and
  `verify()`, and Go's `VerifyWith` keep an in-memory store holding up to
  1,000,000 live credentials, and a second presentation is refused with "this
  credential was already used" (Go returns `ErrCredentialAlreadyUsed`). Share
  one store across servers with `replay_store=RedisNonceTracker(...)`
  (TypeScript `replayStore`, Go `WithReplayStore`), or turn it off for one check
  with `replay_store=False` (`replayStore: false`, `WithoutReplayStore()`).
  `AsyncVerifier` takes its store when it is made, not per call:
  `AsyncVerifier(nonce_tracker=RedisNonceTracker(...))`, or `nonce_tracker=False`
  to turn it off. Single
  use covers credentials valid for 12 hours or less, which is every action
  credential; a longer-lived one, such as a badge or a certificate, is meant to
  be shown many times and is neither refused nor remembered
  (`max_replay_window=`, TypeScript `maxReplayWindowSeconds`, moves that line). A credential is remembered under the SHA-256 of its
  issuer, a zero byte and the SHA-256 of its proof value, until `validUntil`
  plus the skew. The `vouch.nonce` stores record it in one `check_and_mark` step
  (Redis `SET NX EX`), refuse when the store cannot answer, and refuse new
  entries rather than forget live ones when full. The Rust core keeps no state.
- DID revocation fails closed: `RevocationRegistry.is_revoked` raises
  `RevocationUnavailable` when its store or a published list cannot answer, a
  failure is never cached, and `verify_agent_call_async` and the validator
  service refuse with `revocation_unavailable`.
- At the high and critical tiers, the intent recheck needs a seal witnessed by an
  escrow receipt that names the agent. The seal time is the receipt's
  `depositedAt`, which must come after the last heartbeat and no later than the
  action, and the action's time must be the verifier's own, give or take the
  skew. `verify_intent_freshness` takes `now=` and `clock_skew_seconds=`.
  Liveness-conformance trust counts only receipts that verify with
  `prober_public_key` and name the `holder`, and both are required.
- ML-DSA-44 keys use the registered multicodec `mldsa-44-pub` (`0x1210`) and
  `mldsa-44-priv` (`0x1317`) in every language, so an ML-DSA-44 Multikey starts
  with `z4sd`. Saved identity files written with the earlier code keep loading
  and are written with the new one. The published DID documents and the shared
  vectors carry the new code.
- The MCP guard and the `check_revocation` tool check that the issuer is trusted
  before fetching anything, and verify the status list the issuer signed;
  refusals use fixed words. `check_intent_freshness` verifies the reasoned
  action's signature before it judges the seal.
- The Hasura webhook resolves the issuer's key or refuses, takes roles only from
  verified data, refuses when its stores fail, and marks replays in one step. The
  safetensors, MLflow and A2A verify helpers need a key or resolve the issuer's.
  Git commit verification trusts git's own answer and requires the `Vouch-DID`
  trailer to be the did:key of the key that signed the commit, so the trailer
  binds to the signing key itself. `vouch git init` writes that full did:key
  trailer; an older short `did:vouch:` trailer is reported as legacy, never as
  verified.
- Conformance: the L1 replay check presents one credential twice to a
  verifier. The hosted worker ties every answer to its session: its replay
  check presents six credentials, valid and invalid, in a sequence of nine and
  takes the answer as `{ "accepted": [...] }`. A conformance credential proves
  that the named implementation answered every challenge correctly in that
  session; the repository and commit it names are as the client reported them.
  `python -m vouch.conformance` runs from an installed package.
- The TypeScript verifier reports a refused grant with `delegation_<reason>`
  codes (`delegation_revoked`, `delegation_suspended`,
  `delegation_status_unavailable`), spends at most 20 seconds fetching in one
  verification (`maxFetchMs`), and fetches only from public addresses: private,
  loopback and link-local addresses and `localhost` are refused.
- A status list entry with a `statusSize` other than 1 is refused.
- Go's `WithKeyResolver` resolves the credential's own issuer as well as grant
  issuers.
- UniFFI's `VerifyResult` gains `chainValid` and `chainReason`. Swift's
  `Vouch.verify(trustedRoots:)` defaults to `nil` instead of `[]`. WASM takes the
  clock skew only as a whole number from 0 to 120 and booleans only as real
  booleans.
- Recovery shares carry the whole identity. `split_identity` (and
  `splitIdentity`, `signer.SplitBackup`, `recovery_split_identity` and
  `recovery_split_identity_keys` in the Rust core and its C, C++, .NET, Java and
  Swift wrappers) now write `vouch-recovery-2:` shares with a check value. They
  hold the Ed25519 key and, when given (a `KeyPair` or identity, `SplitBackup`,
  `recovery_split_identity_keys`), the DID and the ML-DSA-44 key in `#key-2`.
  Too few shares, a damaged share, a share at index 0 or shares from two
  backups give an error. Shares from earlier releases still recover when you
  pass the DID, because they do not hold it. Earlier releases cannot read the
  new shares, so recover them with this release or a later one. `vouch-recovery-2:`
  shares made without a DID, with none from the caller, name the identity by
  its did:key.
- Identity files are read by the same rules in Python, Go and TypeScript:
  `encrypted` must be true or false, the stated public key must match the
  private key, the file must be a regular UTF-8 file of at most 1 MiB, and its
  scrypt settings must be well formed and within limits. The file must be
  strict JSON: no repeated member names, no NaN or Infinity (in the file or in
  its key texts), no number longer than 4300 digits, and no nesting deeper than
  64 levels, which is checked first. A file that breaks a rule is reported as
  damaged, with the reason ("it is nested too deeply (more than 64 levels)",
  "it holds a number that is too long").
- Making and reading recovery shares needs no post-quantum library. The
  ML-DSA-44 key check recomputes the public key from the private key (FIPS
  204) the same way in Python, TypeScript, Go and the Rust core. Signing with
  ML-DSA-44 in Python still uses `pqcrypto`.
- The Rust core and everything built on it (WASM, Swift, Kotlin, C, C++, .NET
  and Java) refuse to sign with an ML-DSA-44 key pair whose public key does not
  match its private key: "the ML-DSA-44 public key does not match its private key".
- The TypeScript keystore reads and writes the identity file `vouch init` writes,
  and never replaces a saved identity. Files in its earlier layout still open,
  and `EncryptedFileKeyStore.migrate(did)` moves one to the new layout. Saving an
  identity that is already saved changes nothing, and `Agent.create` keeps an
  identity already saved for its domain. `getPublicKey` answers for the current
  layout only.
- The Python, Go and TypeScript sidecars give the same answer to the same
  signing request. All three refuse, with a 400 answer, a request that holds a
  number beyond plus or minus 9007199254740991 (2^53-1), text that is not valid
  Unicode, objects or lists nested more than 64 levels deep, or an object that
  repeats a member name, so every sidecar signs exactly what was sent. The
  nesting depth is checked first, and after that the first problem in the body
  decides the answer. They serve only their exact paths (`//sign` gets 404,
  with no redirect). A request sends one Host header and at most one
  Content-Type, Content-Length and Authorization header, and sends its body
  with a Content-Length header. A body sent with Transfer-Encoding is refused,
  and so is a body shorter than its Content-Length. A Content-Length above the
  1 MiB limit gets 413 before anything is read.
  All three sign `credentialStatus` on `/sign/hybrid`,
  and all three answer a missing post-quantum key with 409 and the same
  advice: run `vouch init --did <did> --add-post-quantum-key`.
- The `aws` extra installs boto3 and the `gcp` extra google-cloud-kms; the
  `azure` extra is gone, because Azure Key Vault has no Ed25519 keys.
- `vouch grade`, the Agent Trust Index, and the web grader report the extra
  signals from evidence that checks out. Post-quantum counts a well-formed
  ML-DSA-44 key in `assertionMethod`; revocation counts a `BitstringStatusList`
  service whose list is issued by the same DID, current, decodable, and signed
  by an `assertionMethod` key; the agent card is `verified` when its
  `vouchCredential` verifies against the domain's DID document, `declared` when
  it only names a DID. Each signal carries its reason, in the text output and in
  `--json` (`signals.reasons`), and JSON adds `card_identity`. The score is
  unchanged. The shared vector `test-vectors/grade` pins the signals and reasons
  for Python and the web grader.

### Added

- `vouch trust <domain or DID>`, `vouch untrust` and `vouch verify --trust`: name
  the trusted starting points for delegation chains. The list lives in
  `~/.vouch/trusted_roots` (one per line, readable only by you), and
  `VOUCH_TRUSTED_ROOTS` overrides it for services.
- `vouch.timefmt` (the one protocol-time parser), `Verifier.check_structure_only`,
  and `vouch.status_list.check_credential_status`, the full status check.
- `Signer.sign_status_list(status_list)` signs a status list as the issuer, ready
  to publish (`post_quantum=True` for a proof set; for a did:key issuer, use it
  only when its credentials carry both proofs, or classical-only credentials
  read `status_unavailable`).
- Rust core and bindings: `verify_with_roots`, `verify_with_keys` and
  `check_credential_status` (C `vouch_verify_with_roots`, `vouch_verify_with_keys`,
  `vouch_check_credential_status`; WASM `verifyWithRoots`, `verifyWithKeys`,
  `checkCredentialStatus`). Go: `signer.VerifyWith` with options
  (`WithTrustedRoots`, `WithPublicKey`, `WithKeyResolver`, `WithReplayStore`,
  `WithStatusFetcher`, ...) and `signer.CheckCredentialStatus`.
- The replay key in every language, for verifiers that keep their own store:
  Python `vouch.nonce.replay_key`, C `vouch_replay_key`, WASM `replayKey`, the
  UniFFI, Kotlin, Swift, .NET and Java bindings (`replayKey` / `ReplayKey`),
  TypeScript `replayKey` and Go `signer.ReplayKey`. The Rust core keeps no
  replay state itself.
- Shared vectors that every language runs: `test-vectors/time`,
  `test-vectors/ed25519-strict`, `test-vectors/proof-set` (the two-proof
  post-quantum form), `test-vectors/data-integrity-eddsa-jcs-2022`, the
  BitstringStatusList strict profile, and more delegation cases (including the
  1 MiB size guard).
- Cloud keys: `AWSKMSProvider` and `GCPKMSProvider` sign with Ed25519 keys held
  by AWS KMS or Google Cloud KMS, and `RotatingKeyProvider(backend=...)` picks
  one by name. The Python and Go sidecars take `--kms aws:<key>` or
  `--kms gcp:<key version>`. Every signature the service returns is checked
  against the key's public half before it is used.
- The Go sidecar opens passphrase-locked identities from the keystore, with
  `VOUCH_KEY_PASSPHRASE` or a prompt on the terminal.
- `vouch validator` runs a heartbeat validator as a service, and the image
  `ghcr.io/vouch-protocol/heartbeat` packages it. The `vouch onboard` heartbeat
  manifest is a Kubernetes StatefulSet with one validator per pod.
- The TypeScript sidecar matches the Python sidecar: loopback by default, a
  token for wider hosts, the saved identity, caller-chosen validity with a
  default and a ceiling, the allow-list, `/sign/hybrid` with the saved
  post-quantum key, and the DID document endpoints.
- `vouch run -- <command>` and `vouch.fence`: start an agent inside a
  file-access fence on Linux. The kernel (Landlock) limits the agent, and every
  process it starts, to its workspace, the system runtime folders, and the paths
  you list. The Vouch Protocol key store always stays outside, secret-bearing
  `VOUCH_*` variables are removed from the agent's environment, and `--report`
  writes a JSON record of the fence that was applied. No administrator rights
  and no new dependencies. See `docs/fenced-run.md`.
- `vouch.ssrf.fetch_json` and `fetch_bytes`: https-only fetches pinned to the
  validated public address, with every redirect re-checked and limits on size
  and total time. The grader uses them for every document it fetches.

### Fixed

- RFC 8785 canonical form in every language: Python and Go write every number
  as ECMAScript does (`1e-7`, `1e+21`, `10000000000000000`), TypeScript writes
  large whole numbers the same way, the Rust core reads every decimal number
  exactly, and Go orders members by UTF-16 code units and writes U+2028 and
  U+2029 as themselves, so a credential canonicalizes the same in every
  language. `test-vectors/jcs` pins the cases.

### Upgrading

- Python 3.1.0 verification:
  - `vouch.verify` and `Verifier.verify` without a key resolve the issuer or
    refuse. For a did:web issuer checked offline, pass `public_key=`.
  - A credential with `credentialStatus` is refused when its status list cannot
    be fetched or checked. Publish a list signed by the credential's issuer, or
    pass `check_status=False`.
  - A credential that carries a delegation chain needs trusted roots: run
    `vouch trust yourcompany.com` once, pass `trusted_roots=`, or set
    `VOUCH_TRUSTED_ROOTS`.
  - `now` must carry a time zone, `clock_skew_seconds` must be 0 to 120, and
    protocol times must follow the strict grammar.
  - Replay protection is on: code that verifies the same credential twice in
    one flow reuses one verifier, or passes `replay_store=False` to the inner
    check. Several servers share one store
    (`replay_store=RedisNonceTracker(redis.Redis.from_url(...))`). A custom
    store implements `check_and_mark` (and
    `check_and_mark_sync` for the synchronous verifier).
  - Treat `RevocationUnavailable` from `RevocationRegistry.is_revoked` as a
    refusal.
  - `verify_intent_freshness` needs an escrow receipt at tiers 3 and 4: pass
    `escrow_public_key=`. The liveness-conformance functions need
    `prober_public_key=` and `holder=`.
  - A DID document that publishes an ML-DSA-44 key with the earlier code should
    publish it again with `0x1210` (a Multikey starting `z4sd`).
- TypeScript SDK 4.1.0: the same verification changes
  (the no-key refusal, status on by default, trusted roots for chains, strict
  times). The full status check is exported as `verifyCredentialStatus`, with
  `STATUS_RESULT_*` for its answers.
- Go: `signer.VerifyWith(cred, signer.WithTrustedRoots("yourcompany.com"))` is
  the one-call verifier. `VerifyIntentFreshness` now takes the escrow's public
  key, the verifier's time and the clock skew. Status checking runs with
  `WithStatusFetcher` or `CheckCredentialStatus`, and did:web keys come from
  `WithPublicKey` or `WithKeyResolver`.
- Rust core, C ABI, WASM and UniFFI: `verify` refuses a credential that carries
  a delegation chain, because it names no trusted roots; use `verify_with_roots`.
  `verify_with_keys` takes the ML-DSA-44 key for a proof set or the earlier
  composite proof. A verifier built on the core calls `check_credential_status`
  for a credential that carries `credentialStatus`.
- Conformance clients answer the worker's `nonce_replay` challenge as
  `{ "accepted": [...] }`.
- Git: re-run `vouch git init` once, so new commits carry the full did:key
  trailer. Older `did:vouch:` trailers are reported as legacy; the new trailer
  binds to the signing key itself.
- The sidecar image is `ghcr.io/vouch-protocol/sidecar:0.2.0`.
- `AzureKeyVaultProvider` and `RotatingKeyProvider(backend="azure-kv")` raise
  `KMSError`, because Azure Key Vault has no Ed25519 keys.
- `AWSKMSProvider` takes its region from the key ARN, `AWS_REGION` or the AWS
  config file, instead of defaulting to us-east-1.
- Recovery shares from before the `vouch-recovery-2:` format need the DID:
  `recover_identity(shares, did=...)`.
- `--key` follows symlinks, so a key file mounted from a Kubernetes Secret
  works. The file it points to must still be a regular file of at most 1 MiB.
- The Python sidecar gives a client 5 seconds to send its headers and 15
  seconds for the whole request, and serves at most 64 connections at once;
  more get 503.
- The TypeScript package (it was 3.0.0):
  - Keystore files: `EncryptedFileKeyStore` writes the same identity files as
    the Python CLI, and 3.0.0 cannot read them. Files from 3.0.0 still load,
    and `migrate(did)` converts one once. The TypeScript sidecar refuses them
    and says to run `migrate`.
  - Saving: `save` never writes over a saved file. A different identity under
    an existing name throws `IdentityExistsError`, and saving the same one
    again does nothing. `Agent.create` with persistence loads the identity
    already saved for its DID, and asks a custom store's `list()` first.
  - Key files: `--key` is resolved by the operating system's realpath, with a
    trailing slash dropped. base64url values take no padding or only the
    padding their length needs, and `load` hands on `"d"` without padding.
  - Errors carry Python's texts: `IdentityNotFoundError`, `IdentityLockedError`,
    `WrongPasswordError` (also for a password given for an identity that is not
    locked) and `IdentityDamagedError`. `MemoryKeyStore.load` throws
    `IdentityNotFoundError`.
  - Store methods: `identities()`, `getPublicKey()`, `isLocked()`,
    `ensurePostQuantumKey()` and `migrate()` are new, and `filename()` is
    public. `StoredIdentity` gains `additionalKeys` and `otherKeys`. `delete`
    removes a damaged file under the name, refuses a folder or a readable file
    that names another DID, and keeps a file it cannot read.
  - Sidecar requests: it signs intents only, so `/sign` and
    `createSidecarServer` no longer take `credential`, `validFrom` or
    `created`. It adds `/sign/hybrid`, `/did`, `/pubkey` and
    `/.well-known/did.json`. The validity comes from `validSeconds`: 300
    seconds when it is left out, and at most `--max-validity` (3600 seconds by
    default). It needs `Content-Type: application/json` (only spaces and tabs
    are trimmed from it) and answers errors as text. It refuses a body shorter
    than its Content-Length and HTTP versions other than 1.0 and 1.1, answers
    HEAD with the headers only, and refuses an allow-list whose issuer is not a
    string.
  - Sidecar start: it takes `VOUCH_ED25519_SEED` in hex only, and needs a saved
    identity or a key, in place of making a temporary one. It listens on
    127.0.0.1, and there it answers only requests whose Host names a local
    host; to listen on another address, pass `--host` and set
    `VOUCH_SIDECAR_TOKEN`. `/health` reports mode `"standard"`, and an unknown
    flag exits with code 2.
  - Recovery: `splitIdentity` writes `vouch-recovery-2:` shares.
    `recoverIdentity` takes 3.0.0 shares only with `opts.did`, and gives the
    did:key for new shares made without a DID. `combineShares` refuses a share
    at index 0.
  - JCS: whole-number doubles at or above 2^53 are written with ECMAScript's
    shortest digits (`1.8017545327810408e16` is `18017545327810410`), which
    changes the signed bytes of credentials holding such numbers. Bigints are
    accepted. `canonicalize` throws `RangeError` for text with a lone surrogate
    and for a bigint too large for a double, so `verifyProof` and the other
    proof verifiers throw it for such a credential instead of verifying it
    (`Verifier.verify` reports it as not valid).

## [3.0.0] - 2026-11-10

This release makes verification stricter by default across the SDKs. Each item
under Changed lists what to do when upgrading.

### Changed

- Delegation chains are verified end to end. Each link carries the signed grant
  it came from (`parentCredential`), and `vouch.verify` checks every grant's
  signature, that each grant names the next delegate, that every grant is
  current, and that no step is broader than the one before it on action,
  target, resource, time, rate, or policy. `Signer.sign(parent_credential=...)`
  issues a child only for the delegate the grant names and only within the
  grant. Upgrading: issue grants with the delegatee's DID
  (`vouch.delegate(..., to=did)`), keep each child's action and target inside
  the grant's set, re-issue delegated credentials with this release, and pass
  `trusted_roots=` or `key_resolver=` to resolve grantors that are not
  `did:key`. The TypeScript SDK, the Go sidecar, and the Rust core apply the
  same rules, pinned by the shared vector `test-vectors/delegation-chain`.
- Numeric policy limits narrow by name: a `max*` limit can only be lowered and a
  `min*` limit can only be raised by a sub-delegation, and other numeric limits
  are carried unchanged. `policy.maxSpend` caps the `amount` of every action
  under the grant. A dimension a link leaves out is inherited from its parent,
  so a later link is held to it. All SDKs apply these rules identically.
- `verify_agent_call` verifies the SessionVoucher's proof, validity window, and
  subject before it uses the voucher's trust value, and evaluates the
  credential and the voucher at the same `at_time`. Upgrading: pass the issuing
  validator's key as `voucher_public_key=`. When no `trust_threshold` is given,
  the threshold follows the consequence tier: 0.5 routine, 0.75 sensitive, 0.9
  critical. The vouch-mcp `check_trust` tool applies the same voucher checks.
- Heartbeat requests are signed by the agent and carry the leaf hashes of the
  actions they commit to. The validator checks the signature, the request
  time, and the action Merkle root before it renews a SessionVoucher, and a
  session that misses more than the configured number of intervals lapses
  until it is reset. Upgrading: create sessions with
  `HeartbeatSession(subject_did=..., signer=...)`, and give the validator a
  `key_resolver=` for subjects that are not `did:key`.
- Merkle trees promote an unpaired node to the next level unchanged, following
  the RFC 6962 tree shape, so a list of leaves and the same list with its last
  leaf repeated have different roots.
- Capability links carry a validity window, and a child link is kept inside its
  parent's. `verify_capability` checks that each link was issued by the
  delegatee its parent names, that its attenuation stays within its parent's,
  and that it is current, and it accepts a `revoked=` oracle for link ids and
  DIDs.
- The reference validator server accepts revocation only from an authorized
  caller: configure `revoke_token` (sent as a bearer token) or a
  `revoke_authorizer`. With neither, revocation over HTTP is off.

### Added

- `vouch.verify` verifies post-quantum credentials. Pass the issuer's ML-DSA-44
  key as `mldsa44_public_key=`, or publish it in the issuer's DID document, and
  both the Ed25519 and the ML-DSA-44 proof must verify. Without an ML-DSA-44
  key, verification raises `MissingMLDSA44KeyError` with a clear message. The
  TypeScript `Verifier.verify` accepts `mldsa44PublicKey` the same way.
- SessionVouchers issued by a validator quorum carry the authority epoch of the
  heartbeat they renew.
- `vouch.verifier.verify_delegation_chain`, `vouch.vc.sign_session_voucher`,
  `vouch.trust_entropy.verify_session_voucher`, and
  `vouch.merkle.root_from_leaf_hashes`.
- `examples/ccg_demo/`: three offline demos of delegation that only narrows,
  trust that decays until renewed, and heartbeat renewal.

## [2.2.1] - 2026-09-08

### Fixed

- `vouch.mcp` works against both lines of the MCP Python SDK. It imported only
  `FastMCP`, which mcp 2.x renamed to `MCPServer`, so a fresh
  `pip install 'vouch-protocol[mcp]'` that resolved to mcp 2.x could not import
  it at all. The base class is now chosen from whichever SDK is installed, and
  `vouch.mcp.MCPServer` is exported alongside `vouch.mcp.FastMCP` as the name
  the newer SDK uses. Both refer to the same protected server.
- `@vouch-protocol-official/mcp` exposes `package.json` through its exports map,
  so tooling that reads the package version at runtime no longer fails with
  `ERR_PACKAGE_PATH_NOT_EXPORTED`. Published as npm 2.2.1.

## [2.2.0] - 2026-09-08

### BREAKING

- Vouch Shield's capability-level rules are removed. `check_permission`,
  `Capabilities`, `PermissionManager`, `TOOL_REQUIREMENTS`, and the
  `vouch/shield/permissions.py` module are gone, replaced by rules that match
  an action, a target, and a resource. Rules files must be rewritten in the new
  format; see `docs/design/shield-v2-and-protected-mcp.md` for the schema and a
  worked example.

### Added

- `@vouch-protocol-official/mcp`, the TypeScript counterpart of
  `vouch.mcp.FastMCP`. `McpServer` is a drop-in replacement for the MCP SDK's
  own, in which every registered tool is protected by default: a call must
  arrive with a Vouch Credential that verifies, comes from a trusted issuer,
  authorises that exact call, and passes Shield, before the tool body runs. A
  tool opts out with `unprotected: true`, and a server missing `VOUCH_RULES` or
  `VOUCH_TRUSTED_ISSUERS` refuses to start. `examples/mcp_server_ts/` is a
  working filesystem server built on it.
- Vouch Shield rules in the TypeScript SDK: `RuleSet`, `loadRules`,
  `parseRules`, and the normalisation and glob primitives, with reason strings
  identical to the Python reference.
- `test-vectors/shield/`, 77 shared decision vectors that both the Python and
  TypeScript implementations run, covering glob depth, normalisation,
  traversal, unusable resources, exact matching, and every load failure.

- `vouch.mcp.FastMCP`, a drop-in replacement for the MCP SDK's `FastMCP` in
  which every registered tool is protected by default. Changing one import makes
  a server refuse to run any tool unless the call arrives with a Vouch
  Credential that verifies, comes from a trusted issuer, authorises that exact
  call, and passes Shield. A tool opts out with `@mcp.tool(unprotected=True)`,
  which warns at registration and on every call. By default a credential
  authorises one call with one set of arguments; `@mcp.tool(resource=...)`
  loosens that to a chosen value when a coarser policy unit such as a path or a
  table name is wanted. A server missing `VOUCH_RULES` or
  `VOUCH_TRUSTED_ISSUERS` refuses to start rather than starting unprotected.
  `vouch.mcp.protect(server)` applies the same checks to a low-level `Server`.
- `docs/Vouch-MCP-Demo-Guide.md`, a four-scene walkthrough whose commands are
  the ones that actually run, and `docs/design/shield-v2-and-protected-mcp.md`,
  the rule schema with the glob and normalisation rules written out.
- `examples/mcp_server/`, a Vouch-protected MCP server over the filesystem, and
  `examples/mcp_server_sqlite/`, the same one-line integration where the
  resource is a table name rather than a path.

### Changed

- The AAT interop adapter maps a leaf's path constraints onto Shield resource
  globs, so Shield refuses an out-of-scope path itself rather than leaving every
  argument decision to the token's own evaluator. The two glob languages differ,
  so patterns are translated rather than copied, and a test asserts the derived
  Shield rule is never wider than the constraint it came from. Constraint forms
  Shield cannot express fall back to the evaluator, and both must allow.
- The `vouch-mcp` server consults Shield before it signs. An intent your rules
  forbid never becomes a credential; the caller gets a structured refusal
  instead, so a denied action is distinguishable from a signing error. Its
  `check_action` tool now takes an action, a target, a resource, and a DID, and
  reports the reason behind its decision. Rules come from `VOUCH_RULES`.
- Vouch Shield rules now match `action`, `target`, and `resource`, the same
  three fields a credential binds in `credentialSubject.intent`, so the policy
  asks the question the evidence answers. `Shield.check(did, action, target,
  resource)` returns a decision carrying a stable reason string you can log and
  alert on. Rules load from YAML or JSON. In a resource pattern, `*` matches
  exactly one path segment and `**` matches any number, and resources are
  normalised before matching, so a path that climbs above its root is refused
  rather than resolved. Anything that does not match a rule is denied, and so
  is a missing or malformed rules file.

### Removed

- The AAT interop adapter's dependence on the removed capability model. It now
  derives Shield rules directly, so nothing in it refers to capability levels.

### Fixed

- `Shield.intercept` called a `Verifier.check_vouch` method that does not exist,
  so signature-checked interception always raised. It now calls
  `check_vouch_credential`.
- `vouch.threshold` raised `AttributeError` instead of `ThresholdError` when the
  native library was present but too old to export a symbol it binds, which
  aborted test collection rather than skipping cleanly. A stale library is now
  detected, reported by name, and skipped in favour of a usable one.
- The trust registry no longer assumes a preset event loop, so it works once
  anything in the process has used `asyncio.run()`, and it leaves the loop as it
  found it.
- The Shield demo signed intents missing `target` and `resource`, so it raised on
  its first credential. It now runs end to end.
- The TypeScript SDK's `Verifier.checkVouchCredential` now resolves a `did:key`
  issuer offline, as the Python reference and this SDK's own `verify()` already
  did. It previously accepted only issuers pinned as trusted roots, so a
  self-certifying `did:key` credential was rejected as an unknown issuer.

## [2.1.0] - 2026-08-02

### Added

- Authority Freshness treats a change in authority state as a first-class input
  to trust freshness, alongside elapsed time and the consequence of the action.
  An authority publishes a signed `AuthorityState` credential carrying a
  monotonic `authorityEpoch` and a status. SessionVouchers and heartbeat
  requests record the epoch they were minted under, and for an action that calls
  for state freshness a verifier refuses a voucher minted under an older epoch,
  even when its time-decay trust still passes. The epoch comparison is local and
  needs no network call at action time; the top consequence tier stops trusting
  cached state and requires a live M-of-N co-sign read at the moment of the
  action. Available in the Rust core and the Python, TypeScript, Go, and
  WebAssembly bindings, signed with `eddsa-jcs-2022` and pinned by a shared
  interop vector. The design came out of a public discussion with Sudip
  Chatterjee ([@aiconsulting4future](https://github.com/aiconsulting4future)),
  who argued that freshness has to account for both elapsed time and authority
  state change, and who supplied the treasury and trading scenario where a
  credential stays cryptographically valid while no longer representing current
  authority.
- Reasoned Action Proofs are now in the Rust core (`core/vouch-core/src/reasoning.rs`):
  justification build, the canonical JCS justification digest, reasoned-action
  sign and verify, and escrow receipt build and verify. The core matches the
  Python reference (`vouch/reasoning.py`) byte for byte, including the stable
  reason strings, and is mirrored to the WASM build and the Go sidecar.
- Event-triggered intent recheck (the secondary seal). A heartbeat proves an
  agent is still running; it does not prove the agent's intent is current at the
  moment of a sensitive action. Someone who knows the pulse interval could line
  up a sensitive action to land in the gap between two heartbeats, riding on an
  intent sealed earlier in the interval. A sensitive action now reseals its
  stated intent at execution time: for a sensitive consequence tier a verifier
  requires a seal made after the last heartbeat boundary and within a
  configurable max age, and rejects a stale seal with a stable reason string
  (`intent_seal_stale:...`). Routine actions are unaffected. This composes with
  the existing justification and escrow primitives and adds no new cryptography.
  Shipped in the Rust core, the Python SDK (`vouch.intent_recheck`), the WASM
  build, and the Go sidecar, with shared cross-language interop vectors under
  `test-vectors/intent-recheck/`. The idea came from a public discussion
  contribution by Sriram Iyer, who described how a sophisticated actor could time
  malicious behavior to land between two heartbeats and proposed re-locking the
  current intent at execution time.

### Changed

- Data Integrity proofs use the W3C hashing algorithm for their signing input:
  the SHA-256 digest of the JCS-canonicalized proof configuration joined with
  the SHA-256 digest of the JCS-canonicalized document, proof configuration
  first. Proofs issued this way verify under conformant `eddsa-jcs-2022` and
  `mldsa44-jcs-2024` implementations. Verification also accepts the earlier
  signing input, so credentials issued before this change keep verifying.
- The post-quantum profile is a Data Integrity proof set. A post-quantum
  credential's `proof` is an array of two independent proofs, one
  `eddsa-jcs-2022` and one `mldsa44-jcs-2024`, each computed over the same
  document with only its own proof configuration. Each proof verifies on its
  own, so a verifier that understands one cryptosuite can still check that
  proof, and both must verify for the credential to be accepted.
- The ML-DSA cryptosuite identifier is `mldsa44-jcs-2024`, matching the W3C
  Quantum-Resistant Cryptosuites identifier. The earlier `mldsa44-jcs-2026`
  identifier is accepted on verification.
- ML-DSA proof values use base64url-nopad Multibase (`u`), the encoding the
  Quantum-Resistant Cryptosuites specification defines. The classical
  `eddsa-jcs-2022` proof value stays base58btc (`z`).
- The MCP server's `verify` tool resolves the issuer's key from the
  credential's DID (`did:key` offline, `did:web` over the network) and confirms
  the signature before returning a verdict. Callers that already hold the
  issuer key can pass it directly for fully offline verification.

### Deprecated

- The composite cryptosuite `hybrid-eddsa-mldsa44-jcs-2026`, whose single
  `proofValue` concatenated the two signatures, is retired. It is accepted on
  verification and is never emitted, so credentials issued before this change
  keep verifying.

## [2.0.0] - 2026-07-05

### Changed (BREAKING)

- Renamed the credential API to `sign` / `verify` across every SDK and the Rust core. `Signer.sign_credential` is now `Signer.sign`, `Verifier.verify_credential` is now `Verifier.verify`, and `sign_credential_hybrid` is now `sign_hybrid`. The same rename applies in the TypeScript, Swift, JVM, .NET, C++, and Go SDKs, and in the C ABI (`vouch_sign_credential` becomes `vouch_sign`, `vouch_verify_credential` becomes `vouch_verify`).

### Removed (BREAKING)

- Removed the legacy v0.x JWS credential path (`Signer.sign()` returning a JWS token, and the JWS `Verifier.verify()` / `check_vouch()`). Credentials are W3C Verifiable Credentials with `eddsa-jcs-2022` Data Integrity proofs.

### Added

- `vouch-mcp`: a Model Context Protocol server that lets any MCP client issue and verify Vouch Credentials (`sign`, `verify`, `create_session`, `check_revocation`, `get_identity`), over stdio or Streamable HTTP, with an optional post-quantum profile.

#### Robotics: living trust, revocation, and accountable safety record

The Python reference adds three robotics capabilities on the same
`eddsa-jcs-2022` credentials:

- `vouch.robotics.liveness`: a robot heartbeat carrying a per-interval motion
  digest (peak force, speed, speed near humans, zone breaches) with trust that
  decays unless a fresh, in-envelope heartbeat keeps arriving.
- `vouch.robotics.revocation`: surgical per-credential revocation via
  BitstringStatusList plus whole-DID kill via the existing registry.
- `vouch.robotics.safety_record`: a tamper-evident incident and near-miss ledger
  summarized into a portable, signed safety-record credential.
- `vouch.robotics.perception`: signed, hash-linked provenance for captured sensor
  frames (camera, lidar, audio, and more), so a robot can prove what its sensors
  saw and a substituted frame is detectable.
- `vouch.robotics.lease`: a short-lived, scope-bounded delegation lease a
  disconnected robot verifies and acts on offline, nesting across vendors.
- `vouch.robotics.physical_quorum`: a cryptographic two-person rule requiring M of
  N attested approvers before a high-consequence physical action is authorized.
- `vouch.robotics.lifecycle`: ownership transfer (chain of custody), key rotation
  (key history), and a signed decommission credential for a robot's whole life.
- `vouch.robotics.conformance`: machine-checkable profiles mapping robot credentials
  to ISO 10218/15066, the EU Machinery Regulation, the EU AI Act, and UL 3300, a
  deterministic conformance checker, and a signed conformance attestation.
- `vouch.robotics.pq`: hybrid post-quantum signing for robot credentials
  (hybrid-eddsa-mldsa44-jcs-2026), backward-compatible dual verification, and a
  re-signing migration path for a robot's decade-long service life.
- `vouch.robotics.embodiment`: cross-embodiment identity continuity, an embodiment
  credential binding an agent to a body and its hardware root, a continuity chain
  proving one accountable agent persisted across bodies, and a fork check.
- `vouch.robotics.custody`: a physical custody handoff chain across human and robot
  actors, a holder-at-time lookup, and condition localization of a state change to
  the responsible hop.
- `vouch.robotics.access`: bounded, revocable robot access to physical
  infrastructure, an operator-signed grant naming a resource, its operations, an
  optional zone, and a time window, paired with a robot-signed request the resource
  authorizes offline, plus shrink-only attenuation of a sub-grant.
- `vouch.robotics.fusion`: fused-sensor provenance, a signed attestation binding a
  robot's fused world model to the ordered set of input frame hashes and the fusion
  method that produced it, with an input digest that makes the input set
  tamper-evident and a check of each input against the robot's perception log.
- `vouch.robotics.wear`: wear and degradation attestation, a robot-signed wear level
  bound to its identity and hash-linked over time, with a deterministic rule that
  narrows its physical capability scope as it degrades, so the derated scope stays a
  valid attenuation of the original.
- `vouch.robotics.consent`: bystander-consent evidence, a robot binds the basis for a
  capture to the capture hash and its identity, holding only hashes, and a bystander
  signs a consent token bound to one capture and robot so it cannot be replayed.

Implemented in Python, TypeScript, Go, and the Rust core (flowing to the Swift,
Kotlin/JVM, .NET, C/C++, and WebAssembly wrappers), byte-identical and pinned by
the robotics interop vector.

#### Robotics: control, operating domain, swarm, and human handover

The Python reference adds four forward-looking robotics capabilities, each with an
interactive website demo and defensive disclosures:

- `vouch.robotics.teleop`: accountable teleoperation handoff, a signed chain of
  control-authority transfers between an autonomous policy and human teleoperators,
  with a controller-at-time lookup and a control-continuity check.
- `vouch.robotics.odd`: operating-domain conformance, an operator-certified operating
  domain and a robot-signed attestation that it stayed inside it, with a deterministic
  in-domain check.
- `vouch.robotics.swarm`: multi-robot swarm accountability, verifiable swarm membership
  and attribution of a collective action to its admitted members.
- `vouch.robotics.handover`: safe robot-to-human handover, a signed handover with the
  force and speed envelope at the release and a recipient acknowledgement bound to it.

Disclosed as PAD-095 through PAD-102. Cross-language ports follow.

## [1.6.3] - 2026-06-15

### Added

#### Claude Code integration for per-region attribution (PAD-061)

The editor wiring and demo for `vouch attribute`: a PostToolUse hook
(`vouch/integrations/claude-code/`) that records the assistant's Edit, Write,
and MultiEdit operations automatically, plus the `who_wrote_this` runnable
example. The attribution engine itself shipped earlier; this release adds the
Claude Code integration and the example on top of it.

## [Unreleased]

### Added

#### Robotics primitives across every language SDK (PAD-064 through PAD-070)

Six capabilities for robots and embodied agents, implemented once in the Rust
core (`core/vouch-core`, module `robotics`) and exposed through the UniFFI and
WebAssembly wrappers (Swift, Kotlin/JVM, .NET, C/C++, and the browser), plus
byte-identical reference implementations in Python (`vouch.robotics`), TypeScript
(`packages/sdk-ts/src/robotics`), and Go (`go-sidecar/robotics`):

- **Hardware-rooted identity**: a `RobotIdentityCredential` binding the robot key
  to a TPM or secure element, so the identity cannot be cloned to other hardware.
- **Model and config provenance**: a re-signable attestation of the model, weights
  hash, safety policy, and config hash, surviving over-the-air updates.
- **Physical capability scope**: force, speed, near-humans, zone, and shift-window
  limits, checked before each actuation, with narrow-only delegation.
- **Robot-to-robot handshake**: a three-message bounded-trust session gated by a
  `did:web` domain trust policy.
- **Black box and kill switch**: an AES-256-GCM encrypted, hash-linked, tamper-evident
  log, plus a verifiable emergency stop constrained to an attested authority.
- **Scannable passport**: a `vouch-passport:` URI for offline QR or NFC verification.

A shared interop vector (`test-vectors/robotics/vector.json`) pins the hardware-root
binding and the config hash, so a robotics credential signed in any language
verifies in every other.

#### Root-anchored hardware-rooted robot identity (PAD-103)

The robotics layer binds the hardware-rooted robot identity to the Root of Trust for
Machine Identity, so a verifier pinning one root confirms in a single offline check both
that a robot comes from a recognized manufacturer and that its identity key is
hardware-rooted:

- **`build_robot_identity`**: a manufacturer recognized by the pinned root to issue robot
  identities issues an authority identity whose subject references the robot's
  hardware-rooted key.
- **`verify_robot_identity_chain`**: anchors the manufacturer's recognition to the pinned
  root, verifies the robot's hardware attestation, and confirms the key the manufacturer
  vouched for is the exact key the hardware attested, with the same anchor-once model and
  reason-code style as the recognized-issuer authority layer.

Implemented in Python (`vouch.robotics.root_identity`), TypeScript, Go, and the Rust
core, with the root-anchored robot identity added to the Root of Trust interop vector
(`test-vectors/root-of-trust/vector.json`).

#### Halos safety-evidence recorder (NVIDIA Halos integration, PAD-105)

An evidence layer for a robot running an NVIDIA Halos-certified stack. Halos certifies
that the stack is safe and secure by design; this records what a specific robot actually
did and binds it to the robot's identity:

- **`SafetyEventRecorder`**: captures the Halos safety-event stream (the Outside-In
  Safety Blueprint components SIPP, SAIM, SEI, SDM, plus emergency stops and operator
  actions) into the tamper-evident, encrypted black-box.
- **`build_safety_evidence` / `verify_safety_evidence`**: the robot signs a
  `HalosSafetyEvidenceCredential` that seals the black-box head and entry count and binds
  them to its identity and to the Halos stack elements it ran on (IGX system-on-module,
  Halos Core, Blueprint applications). A verifier confirms, without the black-box key,
  that the record is unaltered, untruncated, attributable to that robot, and tied to the
  certified configuration, while the payloads stay confidential.

Implemented in the Python reference (`vouch.robotics.halos`) and the Rust core, exposed
through the curated robotics C ABI.

#### State Verifiability runtime (Specification §11, §15)

First-class implementation of the State Verifiability layer the spec
previously described as informative. Six new Python modules animate the
SessionVoucher VC format with a concrete renewal protocol:

- **`vouch.trust_entropy`** — verifier-side decay computation per §11.5.
 `compute_trust_at`, `evaluate_trust`, `check_trust_threshold`,
 `half_life_seconds`, `time_until_threshold`. Closes the previous gap
 where `decay_lambda` was round-tripped through credentials but never
 consumed by any verifier.
- **`vouch.behavioral_attestation`** — per-interval signal collector
 producing the §11.3 `behavioralDigest` (api calls, tokens consumed,
 resources accessed, intent drift). Thread-safe `BehavioralCollector`
 with three reference drift scorers (mean, max, EWMA).
- **`vouch.canary`** — commit/reveal chain per §11.3 / §11.7 giving the
 Heartbeat Protocol a dead-man's-switch property. `CanaryChain` on the
 agent side, `CanaryVerifier` on the validator side, both stateful and
 thread-safe.
- **`vouch.merkle`** — binary Merkle tree primitives with RFC 6962 domain
 separation. `MerkleTree`, `InclusionProof` (O(log n) selective
 disclosure), `compute_action_merkle_root` for the §11.3
 `actionMerkleRoot` field. Used by Heartbeat and adjacent to PAD-017
 Reasoning Trees and PAD-042 transparency-log anchoring.
- **`vouch.heartbeat`** — orchestration per §11.3. `HeartbeatRequest`
 wire format, `HeartbeatSession` (composes canary chain + behavioral
 collector + action tracker), `HeartbeatScheduler` (asyncio periodic
 firing with caller-supplied submit callback), `HeartbeatValidator`
 (single-validator implementation that issues SessionVouchers and walks
 per-session canary state and interval-index monotonicity).
- **`vouch.quorum`** — M-of-N federation per §11.6. `QuorumValidator`
 wraps a HeartbeatValidator with a role tag and optional weight;
 `HeartbeatQuorum` coordinates N validators and aggregates trust
 parameters across approvers (default: min `initial_trust`, max
 `decay_lambda`, min validity window, intersection of scopes).

#### BitstringStatusList

Reference implementation of VC-BITSTRING-STATUS-LIST for
credential-level revocation and suspension status (Specification §11.2)
across Python, TypeScript, and Go SDKs:
 - `StatusList` class (in-memory bitstring with gzip + base64url multibase encoding per W3C §4.2, 131,072-bit minimum, deterministic gzip headers across languages).
 - `build_status_list_credential` / `buildStatusListCredential` / `BuildStatusListCredential` issuers for `BitstringStatusListCredential` VCs.
 - `build_status_list_entry` / `buildStatusListEntry` / `BuildStatusListEntry` builders for the `credentialStatus` reference attached to a Vouch Credential.
 - `verify_status` / `verifyStatus` / `VerifyStatus` for verifier-side bit lookup with structural validation.
 - `build_vouch_credential` (and TS / Go equivalents) accept an optional `credential_status` / `credentialStatus` / `CredentialStatus` parameter to attach a status entry at issuance.
 - `StatusList.to_state_dict` / `from_state_dict` (and TS / Go equivalents) for persistence between issuer restarts, including the allocation cursor that is not recoverable from the encoded bitstring alone.
 - `FilesystemStatusListStore` (Python) reference filesystem-backed store with atomic writes.
- **HTTP fetcher for verifier-side status list retrieval** (`vouch.status_list_fetcher.StatusListFetcher`): in-memory TTL cache, conditional GETs via `ETag` / `If-Modified-Since`, configurable response-size limit, `force_refresh` for verification-failure handling. Uses the existing `httpx` dependency.
- **Cross-language test vector** at `test-vectors/bitstring-status-list/vector.json` with a deterministic generator (`generate.py`). Python and TypeScript implementations produce byte-identical encoded output for the same revoked indices; Go's `compress/flate` produces a valid DEFLATE stream that decodes equivalently (-required equivalence).

### Tests
- 48 Python tests, 32 TypeScript tests, and 39 Go tests covering construction validation, bit operations, encoding round-trip, structural validation, end-to-end revocation flow, state dict persistence, filesystem store atomicity, HTTP fetcher caching and conditional GETs, package exports, and cross-language interop.

## [1.6.0] - 2026-04-29

### Added

standards-aligned alignment with backward-compatible coexistence of the legacy v0.x JWS path.

- **Verifiable Credentials issuance** (`Signer.sign`): produces a VC Data Model 2.0 credential carrying the agent's intent (`action`, `target`, required `resource`), reputation, and optional delegation chain.
- **Data Integrity proofs** with the `eddsa-jcs-2022` cryptosuite (`Verifier.verify`): proof attaches as a sibling object on the credential, no Base64-wrapping of the payload.
- **JCS canonicalization** (`vouch.jcs`): RFC 8785 implementation. Cross-implementation interop verified against shared test vectors at `test-vectors/jcs/vectors.json`.
- **Multikey verification methods** (`vouch.multikey`): multibase + multicodec encoding for Ed25519 (`0xed01`) and ML-DSA-44 (`0x1207`). Algorithm-agnostic key resolution via `DIDDocument.get_ed25519_public_key()` (auto-falls-back to legacy JWK).
- **Hybrid post-quantum profile** (`Signer.sign_hybrid`): optional `hybrid-eddsa-mldsa44-jcs-2026` cryptosuite. Both Ed25519 and ML-DSA-44 sign the same JCS canonical bytes for graceful verifier downgrade. Aligns with NIST CNSA 2.0 / NSM-10 migration timelines. Requires `pip install vouch-protocol[pq]` for the optional `pqcrypto` dependency.
- **VC envelope helpers** (`vouch.vc`): `build_vouch_credential`, `build_session_voucher`.
- **Async verifier credential path** (`AsyncVerifier.verify`, `AsyncVerifier.check_vouch_credential`): mirrors the sync path with async DID resolution.
- **Three-language interop** with TypeScript (`typescript/`) and Go (`go-sidecar/`) producing byte-identical canonical form.
- **Three new defensive disclosures** (PAD-039, PAD-040, PAD-041) plus 16 amendments to existing PADs documenting Data Integrity embodiments and JCS-determinism properties.

### Changed
- `Signer` constructor now derives raw Ed25519 bytes from the JWK seed for the modern Data Integrity path. Existing callers using `Signer.sign()` are unaffected.
- `did_web.DIDDocument` adds `get_public_key_multibase()` and `get_ed25519_public_key()` helpers.

### Deprecated
- Legacy v0.x JWS paths (`Signer.sign`, `Verifier.verify`, `Verifier.check_vouch`) remain operational during the deprecation window. New code should prefer the credential methods.

## [1.5.0] - 2026-03-03

### Added
- C2PA Certificate Authority infrastructure
- Multi-layer sonic watermark embedding with Hamming(7,4) error correction
- Psychoacoustic masking for frequency-adaptive watermark amplitude
- Audio bridge routes for real-time watermarking service
- Prior art disclosures PAD-028 (cross-modal identity provenance) and PAD-029 (Eldear scam protection)

### Changed
- Bridge server now includes audio watermarking endpoints
- WASM core upgraded from single-layer to multi-layer spread-spectrum embedding
- Setuptools config excludes `vouch.pro` from published packages

### Fixed

- The TypeScript SDK's `Verifier.checkVouchCredential` now resolves a `did:key`
  issuer offline, as the Python reference and this SDK's own `verify()` already
  did. It previously accepted only issuers pinned as trusted roots, so a
  self-certifying `did:key` credential was rejected as an unknown issuer.
- Legacy single-layer fallback preserved for backwards compatibility in watermark detection

## [1.4.0] - 2026-01-05

### Added
- **Vouch Git Workflow** - One-command SSH signing for git commits
 - `vouch git init` - Configure SSH signing, install commit hooks, inject badge
 - `vouch git status` - Show current Vouch git configuration
- Commit trailer hook with Vouch-DID for supply chain security
- CI workflow for verifying Vouch signatures on PRs
- README badge injection ("Protected by Vouch")
- Chain of Custody (delegation chains) for multi-agent systems

### Changed
- Updated README with hero image and viral Quick Start
- Formatted entire codebase with ruff

### Fixed
- Resolved jwcrypto deprecation warnings
- Python 3.9 compatibility for type hints

## [1.3.1] - 2025-12-31

### Added
- `reputation_score` parameter to `Signer.sign()` 
- Reputation field in `Passport` dataclass
- Prior art disclosure system (PAD-001, PAD-002, PAD-003)

### Changed
- Updated documentation with visual diagrams

## [1.3.0] - 2025-12-28

### Added
- Apache 2.0 as default license
- Comprehensive README with use cases

### Changed
- Major README overhaul

## [1.2.0] - 2025-12-15

### Added
- Key revocation registry
- Reputation engine with event tracking
- Cloud KMS providers (AWS, GCP, Azure)
- TypeScript SDK (separate package)
- Redis-backed stores for all components
- Kafka integration for reputation events

### Changed
- License structure redesign

## [1.1.3] - 2025-12-10

### Added
- Comprehensive test suite (76 tests)
- AsyncVerifier for concurrent verification
- Caching layer (Memory, Redis, Tiered)
- Rate limiting with Redis support
- Nonce tracking for replay protection

## [1.1.0] - 2025-12-01

### Added
- Audio signing for real-time voice
- Key rotation with RotatingKeyProvider
- Agent registry for key discovery
- Metrics collection with Prometheus format

### Changed
- Improved verifier performance

## [1.0.0] - 2025-11-15

### Added
- Initial release
- Signer with Ed25519 keys
- Verifier with DID resolution
- JWS token format
- Basic documentation

[Unreleased]: https://github.com/vouch-protocol/vouch/compare/v1.5.0...HEAD
[1.5.0]: https://github.com/vouch-protocol/vouch/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/vouch-protocol/vouch/compare/v1.3.1...v1.4.0
[1.3.1]: https://github.com/vouch-protocol/vouch/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/vouch-protocol/vouch/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/vouch-protocol/vouch/compare/v1.1.3...v1.2.0
[1.1.3]: https://github.com/vouch-protocol/vouch/compare/v1.1.0...v1.1.3
[1.1.0]: https://github.com/vouch-protocol/vouch/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/vouch-protocol/vouch/releases/tag/v1.0.0
