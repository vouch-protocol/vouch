# SPIFFE vectors

A SPIFFE ID names a workload. A binding is a credential in which an agent says
which workload it runs as. The Python SDK (`vouch/identity/spiffe.py`) made these
files.

| File | What it has |
|---|---|
| `binding.json` | One binding with the Ed25519 proof alone, byte for byte, from a fixed key. Made by `generate.py`. |
| `svid-chains.json` | Certificate chains that every SDK takes or refuses alike. Made by `generate.py`. |
| `bindings.json` | IDs, bindings and files of bindings. Made by `bindings_generate.py`. |
| `peer-certificates.json` | TLS client certificates, and the SPIFFE ID or refusal each SDK reads from them. Made by `peer_certificates_generate.py`. |
| `svid-certificates.json` | Good and refused keys and signatures in workload certificates (ECDSA, RSA and ML-DSA, RSA-PSS settings, compressed keys, odd RSA exponents, chain sizes), with the plain words each SDK says for a refused one. Made by `svid_certificates_generate.py`. |

```
PYTHONPATH=. python test-vectors/spiffe/bindings_generate.py          # write bindings.json
PYTHONPATH=. python test-vectors/spiffe/bindings_generate.py --check  # is it up to date?
```

| Language | Command for `bindings.json` |
|---|---|
| Python | `pytest tests/test_guard_extra_vectors.py -k spiffe` |
| TypeScript | `cd packages/sdk-ts && npx vitest run tests/spiffe-bindings-vector.test.ts` |
| Go | `cd go-sidecar && go test ./spiffe/ -run Vector` |

## bindings.json

`languages` and `why` are what they are in `guard-decision`: the languages a case
is for, and why not the others.

**`ids`**: `id` is a value of any kind. `trustDomain` and `path` are its two
parts, or null when it is no SPIFFE ID. An ID with an empty path names no
workload.

**`drafts`**: the binding for `did` and `spiffeId`, before it is signed. `now` is
cut to a whole second. When there is no binding, `draft` is null, and `reason`
says why when it is about the SPIFFE ID. A binding lasts from 1 second to 30 days.

**`checks`**: `binding`, with what the server knows, and what it says in `expect`.

| Member | What it is |
|---|---|
| `publicKey` | The agent's key, when the server has one. A `did:key` holds its own. |
| `trustDomains` | The only trust domains this server takes, or null for any. |
| `clockSkewSeconds` | How far two clocks may be apart. |
| `maxLifetimeSeconds` | The longest binding this server takes. |
| `checkWindow` | False: do not look at the time. |
| `mldsaPublicKey` | The agent's ML-DSA key, when the server has one, as a `u` Multikey. A `did:key` does not carry it, so the server pins it. |
| `requirePostQuantum` | True: a binding counts only with both proofs, the ML-DSA one under `mldsaPublicKey`. |

A binding carries the Ed25519 proof alone, or a proof set of it and an ML-DSA
proof. With `mldsaPublicKey`, both must hold. Without it, the Ed25519 proof
alone, or the one in a set, counts only when `requirePostQuantum` is false.
`mldsa` is the agent's ML-DSA key pair, for an SDK that signs one itself, and
`otherMldsa` a key that signed nothing here.

The checks run in this order, and the first problem is the one it says: how it
looks, the key, the signature, how long it lasts, the time, the trust domain.

**`files`**: a file with a list of bindings, or with one. `file` has its `text`,
or `b64` for bytes that are not text.

| Member | What it is |
|---|---|
| `usable` | False: it is no such file. A server does not start with it. |
| `bound` | The SPIFFE IDs of each agent, in the order of the file. Their time is looked at when the agent calls. So is the signature of an agent that is no `did:key`, since its key is known only then. |
| `wrong` | The bindings that do not count, by their number in the file, from 1. A server does not start with one of these either. In a file that changes while it runs, the others go on counting. |
