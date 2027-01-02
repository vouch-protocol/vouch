# Vouch test vectors

Canonical, language-independent fixtures that define the cross-implementation
contract for Vouch Protocol. Python is the source of truth; every other language
(Go, TypeScript, Rust, and the wrappers) must reproduce these outputs exactly.

There are two families of vectors in this directory:

- **Spec-format vectors**, maintained by hand or by a per-folder `generate.py`:
  `jcs/`, `data-integrity-eddsa-jcs-2022/`, `hybrid-eddsa-mldsa44/` (a
  refusal vector: the earlier composite proof, which every verifier refuses
  as of 4.0), `slhdsa128-jcs-2024/` (SLH-DSA-SHA2-128s keys, signatures and
  credentials, written by the Rust core), `proof-set/` (post-quantum proof
  sets; `issuer.json` says who a proof speaks for: the credential's issuer is a
  DID, and every proof of a set names a key of it), `require-suites/` (the verifier's
  `requireSuites` setting, written by the Rust core), `spiffe/` (a binding of an
  agent to its SPIFFE ID, and which methods may sign it; the workload
  certificate chains every SDK must judge alike, `svid-chains.json`,
  `peer-certificates.json`, and the keys and signatures they may use,
  `svid-certificates.json`), `call-resource/` (what a tool call must name as its
  resource, from its arguments and a template),
  `bitstring-status-list/`, `audit-trail/` (the exact line each entry is
  written as, every refusal when a trail is read, and signed heads, exports
  and oversight records: `lines.json`, `trail.jsonl`, `checks.json`,
  `signed.json`), `transparency/` (log roots, inclusion and consistency
  proofs, signed tree heads, and the two checks a reader makes),
  `flight-recorder/` (the recorder's plain line), `robotics/` (with
  `peer-times.json`, the signed times a robot reads a peer message at),
  `did-webvh/`,
  `heartbeat-equivocation/` (session lineage: when two signed openings prove a
  key is held twice), `authority-state/`, `http-resource/` (the resource
  string an HTTP request binds to: method, URL and body digest),
  `http-call/` (what a guard answers to one HTTP request, played in Go, Rust,
  C++, .NET, Java and Swift and written by the Python guard),
  `resource-template/` (what a template such as `reports/{path}` gives for the
  arguments of a tool call), `revoked-list/` (which credentials a server's own
  list of revoked agents and grants refuses, and which lists cannot be used),
  `guard-span/` (what a guard's trace span shows for one decision),
  `guard-log/` (what a guard's refused log line shows for a note and a detail),
  `justification/` (a justification is accepted only for the action it names,
  when signing and when verifying), `deliberation/` (what the check of an
  announced action must answer: the wait, the witness, vetoes and the caller's
  own class rule), `grant-lifetime/` (which grant a policy's
  `credential.maxGrantLifetime` refuses: too long, no end date, or exactly at
  the limit), `agent-verify/` (what `load` and `verify` of the agent class in
  the C++, .NET, Java and Swift SDKs answer, with and without the status lists
  a credential names), `record-keys/` (a log's tree head or an outcome
  commitment is accepted only when its signature was checked: with no key,
  only a did:key party is checked, and any other is refused with a reason that
  says to pass the key), `record-proofs/` (every signed record carries an
  Ed25519 and an ML-DSA signature: what a check answers when both are good, when
  one is missing, wrong or from another key, and with the opt-out).
- **Runtime-module vectors** (this document), produced by one shared harness at
  [`scripts/gen_runtime_vectors.py`](../scripts/gen_runtime_vectors.py): one
  folder per runtime module that the ports in issues #94 through #105 implement.

## Runtime-module vectors

| Folder | Python module | Spec section | What it covers |
|---|---|---|---|
| `trust_entropy/` | `vouch.trust_entropy` | 11.5 | Time-decaying trust, half-life, time-to-threshold |
| `quorum/` | `vouch.quorum` | 11.6 | M-of-N vitals service coordination and trust aggregation |
| `merkle/` | `vouch.merkle` | 11.3 | Merkle tree, root, inclusion proofs (RFC 6962) |
| `canary/` | `vouch.canary` | 11.7 | Commit/reveal canary chain |
| `behavioral_attestation/` | `vouch.behavioral_attestation` | 11.3 | Per-interval behavioural digest and drift scorers |
| `heartbeat/` | `vouch.heartbeat` | 11.3 | Heartbeat request wire format and validation |

Folder names match the Python module names so a porter mapping "the
`trust_entropy` module" finds the same-named folder.

## Heartbeat sessions, vitals services and receipts

These folders are written by
[`scripts/gen_heartbeat_vectors.py`](../scripts/gen_heartbeat_vectors.py) and
played in Python by `tests/test_heartbeat_vectors.py`. Each folder has a
README with the shape of its cases.

| Folder | Python module | Spec section | What it covers |
|---|---|---|---|
| `heartbeat-agent/` | `vouch.heartbeat.session`, `vouch.heartbeat.lineage` | 11.3, 11.10 | What an agent signs and sends at each step, and its lineage file after each one |
| `heartbeat-vitals/` | `vouch.heartbeat.vitals`, `vouch.heartbeat.lineage` | 11.3, 11.7, 11.10 | What a vitals service answers to each heartbeat of a script, the session it keeps, and its lineage records (`vector.json` by hand, `random.json` from a fixed seed) |
| `heartbeat-files/` | `vouch.heartbeat.lineage`, `vouch.servers.vitals` | 11.10 | The vitals service's journal, the agent's lineage file and the revocation file, read and written byte for byte |
| `heartbeat-routes/` | `vouch.servers.vitals` | 11.3 | The vitals service's nine web routes: request in, status and body out |
| `heartbeat-store/` | none (the store rules in its README) | 11.3 | `read` and `commit` of the store a vitals service writes through |
| `conformance-receipt/` | `vouch.heartbeat.conformance` | PAD-073 (not in the specification) | Liveness receipts: built, checked, trust over time, and when to revoke |

## Delegation chains

`delegation-chain/` is written by
[`scripts/gen_delegation_chain_vectors.py`](../scripts/gen_delegation_chain_vectors.py).
Keys come from fixed seeds and every time is fixed, so a rerun gives no diff
(`--pq` also rewrites `grant-proofs-pq.json`, whose ML-DSA-44 signatures are
randomized).

| File | What it covers |
|---|---|
| `vector.json` | Chain verification (Specification 9.3) over the older nested form |
| `size-guard.json` | The 1 MiB encoded-chain guard, applied to a `vector.json` case |
| `grant-proofs-pq.json` | Grants signed with a post-quantum proof set |
| `flat.json` | Flat chains: grant digests, sub-grants that name their parent grant, and the binding rule |

`flat.json` has four lists:

- `digests`: `{name, note, grant, digest}`. `grant_digest(grant)` is
  `"u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(grant)))` and must equal
  `digest` exactly.
- `cases`: the `vector.json` case shape, `{name, note, now, trustedRoot,
  credential, expected}`. Evaluate `verify_delegation_chain` at `now`;
  `expected` is null for a valid chain, otherwise the reason code. The
  `top_level_*` cases check the verified credential's own binding fields,
  which the full verifiers check in their shape check too: a
  `parentGrantDigest` that is not a string, or a digest together with a
  non-empty `delegationChain`, is `malformed_delegation`. A sub-grant with a
  string digest and no chain is valid on its own.
- `generated`: `{name, note, form, links, now, trustedRoot,
  expectedChainBytes, expectedCredentialDigest, expected}`. Chains too large to
  check in (200 flat links, the nested form at 9 and 10 links). Build the chain
  the top-level `generator` entry describes, check its size and digest, then
  verify it.
- `fleet`: `{name, note, trustedRoot, credentials, expected, index}`.
  Credentials presented one by one, root first, to the fleet verifier;
  `trustedRoot` maps a DID to its Multikey. A refusal reads
  `credential {index}: {expected}`. Before any key is looked up, each
  credential in order: a binding field of the wrong type, or a digest together
  with a non-empty `delegationChain`, is `malformed_delegation`; credential 0
  carries neither a digest nor a non-empty `delegationChain`; a later
  credential with a digest carries the digest of the credential before it; a
  later credential with a non-empty `delegationChain` (an older nested
  sub-grant, or an action that embeds its chain) ends it with a link whose
  `parentCredential` is JCS-equal to the credential before it. Anything else
  is `delegation_parent_mismatch`; a credential with neither binding is read
  as before.

## Artifacts of earlier releases

`compat-4.3.0/` holds what the published 4.3.0 packages issued: credentials,
grants, sub-grants and status lists, with one proof and with both. The programs
in `compat-4.3.0/make/` made them with the Python, TypeScript and Go packages of
that release, and their output is kept as it was. `compat-4.3.0/generate.py`
arranges it into verifier requests, each with the answer the "Upgrading to 4.4"
section of [`CHANGELOG.md`](../CHANGELOG.md) gives for it. It signs nothing, so
it always writes the same file. Every language runs it.

## Vector format

Each `vector.json` shares one shape, modelled on `jcs/vectors.json`:

```json
{
  "description": "human-readable summary a porter can consume without reading Python",
  "module": "vouch.<module>",
  "spec_reference": "Specification 11.x",
  "version": "1.0",
  "pinned": { "now": "2026-01-01T00:00:00Z", "uuid": "urn:uuid:...", "os_urandom": "..." },
  "cases": [
    { "name": "...", "function": "...", "input": { ... }, "expected": { ... } }
  ]
}
```

- `cases` is an ordered list. Each case names the `function` under test, the
  `input` that drives it, and the `expected` output to match.
- `pinned` appears only where a module reads a clock, a UUID, or randomness
  (`canary`, `heartbeat`, `quorum`, and the `now` used by `trust_entropy`).

### Byte encodings

Values follow the conventions the modules already emit, so a port can compare
against its own output directly:

- **Multibase base64url-no-pad** (prefix `u`): Merkle roots and proof siblings,
  canary commitments and reveals, `actionMerkleRoot`.
- **Hex** (lowercase, no prefix): raw 32-byte SHA-256 leaf and node hashes.
- **Base64** (standard, padded): fixed secret inputs, for example
  `canary` `secret_b64`.
- **ISO-8601 UTC** with a trailing `Z`: all timestamps.

## Regenerating

```bash
python scripts/gen_runtime_vectors.py
```

This rewrites all six `vector.json` files. Re-running it produces no diff.

## Determinism contract

The harness removes every source of non-determinism so the output is stable:

- The clock is pinned to **`2026-01-01T00:00:00Z`**. `trust_entropy` and
  `heartbeat` receive it through their existing `at_time` / `now` parameters;
  the `LivePass` builder (`sign_live_pass` in `vouch/credential.py`) has its `datetime.now` pinned.
- The `LivePass` UUID is pinned to
  **`urn:uuid:00000000-0000-4000-8000-000000000001`**.
- `os.urandom` (canary secrets) is pinned: the nth call (0-indexed) returns the
  single byte `(n + 1)` repeated to the requested length, and the counter resets
  for each vector. So the first canary secret is `0x01` repeated 32 times, the
  second is `0x02` repeated 32 times, and so on.

`tests/test_runtime_vectors.py` regenerates every vector in memory under the same
pinned context and asserts byte-for-byte equality with the committed file, so CI
fails the moment a module drifts from its vector.

## A note for porters on floats

The `trust_entropy` vectors carry the exact Python `float` results, which keeps
the Python self-check exact. Across languages, `exp()` and `log()` can differ by a
unit in the last place, so a Go or TypeScript port should compare these values
within a small tolerance (for example, `1e-12` absolute) rather than requiring
bit-identical floats. The structural vectors (merkle, canary, heartbeat, quorum)
are hash- and string-based and must match exactly.
