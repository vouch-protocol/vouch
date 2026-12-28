# go-sidecar

The Go side of Vouch Protocol. It holds three things:

- `cmd/vouch-sidecar`: the signing sidecar, the one sidecar every language uses.
- `signer/`: the Go signer and verifier (credentials, Data Integrity proofs, delegation, status lists, did:webvh, authority state, identity chains).
- `robotics/`: the robotics profile in Go, byte-compatible with the Python, TypeScript and Rust implementations through the shared vectors in `test-vectors/robotics/`.

**Reference:** the sidecar's routes are in the [sidecar HTTP API reference](https://vouch-protocol.org/reference/sidecar/) (and in [openapi.json](openapi.json), an OpenAPI 3.1 document generated from the route table), its flags on the [command-line page](https://vouch-protocol.org/reference/cli/#cmd-sidecar), and the Go packages on [pkg.go.dev](https://pkg.go.dev/github.com/vouch-protocol/vouch/go-sidecar).

`attenuation/` holds the narrowing rules for delegation, and `policy` reads the policy file with the same checks and the same messages as the Python and TypeScript readers.

The protocol rules themselves (the verifier's decision, issuance, delegation and grant chains, the narrowing rules, trusted roots, authority state, heartbeat lineage, the fleet check, JCS and FROST) run in the Rust core (`core/vouch-core`), the same code every other SDK calls. Go reaches it through cgo and the core's C ABI (`internal/core`). Go keeps the host's jobs: the HTTP server, keys, fetching, the replay store and the Go API.

## Build

The module links the Rust core as a static library, so a build needs a C compiler (cgo is on) and Rust:

```bash
bash build-native.sh        # builds core/uniffi and puts lib/libvouch_core_uniffi.a and lib/vouch_core.h here
go build ./cmd/vouch-sidecar
```

Run `build-native.sh` again after the core changes. To build for another platform, set `CARGO_BUILD_TARGET` to the Rust target and build Go with the matching `CC`, `GOOS` and `GOARCH`.

## Examples

The [credential verification example](examples/verify-credential/README.md) reads a credential from a JSON file, trusts one issuer DID, and shows both a valid result and a refusal after the credential is changed. Run it from this directory with `go run ./examples/verify-credential <credential.json> <trusted-issuer-did>` after building the native core.

## The signing sidecar

The sidecar holds the agent's signing key in its own process, so the model that asks for signatures never has the key. The agent asks it over HTTP on localhost, and the sidecar signs only what the policy's rules allow for its own DID.

Get the binary one of these ways:

- Download it from a `sidecar-v*` release at https://github.com/vouch-protocol/vouch/releases. Each release has `vouch-sidecar-linux-amd64`, `vouch-sidecar-linux-arm64`, `vouch-sidecar-darwin-amd64`, `vouch-sidecar-darwin-arm64` and `vouch-sidecar-windows-amd64.exe`, a `SHA256SUMS` file to check them against (`sha256sum --check --ignore-missing SHA256SUMS`), and a build provenance attestation for each.
- Run the container image: `docker run ghcr.io/vouch-protocol/sidecar:latest`.
- Build it from this folder (see Build above).

`go install ...@latest` cannot build it, because the module download has no Rust core to link. `vouch sidecar` (Python) and `vouch-sidecar-ts` (the TypeScript SDK) are launchers: they find this binary and run it with the flags you give. They look at `VOUCH_SIDECAR_BIN` first, then `vouch-sidecar` on the PATH. When `vouch sidecar` finds none, it downloads the release binary for the platform it runs on, checks it against the SHA-256 hash the package pins for that release and against `SHA256SUMS` before making it executable, and keeps it in `~/.vouch/bin`. A kept binary is hashed again before each run. A binary that does not match is deleted and never run.

The release binaries are built by `.github/workflows/publish-sidecar-binaries.yml` on a `sidecar-v*` tag, each on a runner for its platform: the core is built as a static library for that target, then linked in with cgo. The Linux binaries are built on Ubuntu 22.04 and need glibc 2.35 or later.

### Run it

The sidecar will not start without a policy file. `vouch policy init --signer --action transfer` writes one that lets this machine's own DID sign `transfer` and nothing else, and `vouch policy check` lists the problems in one. The sidecar reads JSON only.

```bash
vouch init -y                                  # an identity in ~/.vouch/keys
vouch policy init --signer --action transfer   # what it may sign
vouch-sidecar                                  # listens on 127.0.0.1:8877
```

A policy that lets the sidecar sign one action:

```json
{
  "version": 1,
  "target": "payments",
  "trust": { "issuers": ["did:key:z6Mk..."] },
  "rules": [
    { "did": "did:key:z6Mk...", "allow": [{ "action": "transfer", "resource": "**" }] }
  ]
}
```

The sidecar refuses to start when the rules have nothing for its own DID, unless the policy sets `signing.allowAnyAction`.

A `"*"` rule is for the callers `trust` accepts. The sidecar signs by it only when its own DID is one of those callers, or when the request brings a grant that starts at a root in `trust.roots` (`parentCredential`) and the sidecar can check every signature in it. A did:key grant always checks. For a did:web company, put its key in `trust.keys`. For anything else, add a rule for the sidecar's own DID.

| Policy section | What the sidecar reads from it |
|---|---|
| `rules` | What it may sign for its own DID. `checks.requireResource` refuses a credential with no resource |
| `signing` | `defaultValidity` (5 minutes if unset), `maxValidity` (1 hour if unset, 12 hours at most), `hybrid` (the post-quantum proof set), `consent` (`never`, `first-use`, `always`), `allowAnyAction`, `allowGrants` (sign an intent that names a delegatee, when a rule allows everything under its resource, such as `reports/**`; off by default, and the consent question then reads "Grant authority to") |
| `network` | `allowedOrigins` (browser origins that may call it), `allowedHosts` (the Host names it answers) |

### Flags and settings

| Flag | Setting | Meaning |
|---|---|---|
| `--policy` | `VOUCH_POLICY` | The policy file (else `./vouch-policy.json`) |
| `--key` | `VOUCH_KEY` | Where the key is: a Multikey key file, `keyring:<did>`, `kms:aws:<key>`, `kms:gcp:<key version>`, the key itself, or `ephemeral[:<domain>]`. `--key` wins |
| `--did` | `VOUCH_DID` | The identity to sign as, when the keystore holds more than one |
| | `VOUCH_GRANT` | A file that holds a grant or a grant chain. Every credential is signed under it |
| `--host` | `VOUCH_SIDECAR_HOST` | Address to listen on (default `127.0.0.1`) |
| `--port` | `VOUCH_SIDECAR_PORT` | Port (default 8877) |
| | `VOUCH_SIDECAR_TOKEN` | The bearer token callers send. Required on any address but loopback |
| | `VOUCH_KEY_PASSPHRASE` | Opens a passphrase-locked identity |
| `--otel-endpoint` | | An OpenTelemetry collector for traces. Each signing request's span carries `vouch.operation` and `vouch.decision` |
| `--verbose` | | Log every request |

With no key the sidecar does not start, and it never makes up a lasting one. A removed setting that is still set (`VOUCH_PRIVATE_KEY`, `VOUCH_ED25519_SEED`, `VOUCH_KEYSTORE`, `VOUCH_SIDECAR_KMS` and the others) stops the start, by name, with what replaces it. Flags that moved into the policy (`--allowlist`, `--default-validity`, `--max-validity`, `--hybrid`, `--consent`, `--allow-origin`) are no longer flags.

`--key` reads only the Multikey key file. Convert an older key once with `vouch keys convert <file> --out <new file>`.

### Endpoints

| Endpoint | What it returns |
|---|---|
| `POST /sign` | A credential for the intent, with an `eddsa-jcs-2022` proof |
| `POST /sign/hybrid` | The same, with the post-quantum proof set |
| `POST /sign/content` | A signature over page content, for the browser extension (only with `signing.consent` on) |
| `GET /health` | Readiness, the DID, the key source, the validity settings, the last signature time |
| `GET /did` | The DID and its verification method |
| `GET /pubkey` | The public keys as Multikeys |
| `GET /.well-known/did.json` | The DID document, with every key the sidecar signs with |

```bash
curl -s http://127.0.0.1:8877/sign -H 'Content-Type: application/json' \
  -d '{"intent": {"action": "transfer", "target": "payments", "resource": "invoice/42"}, "validSeconds": 120}'
```

A request carries `intent`, and may add `validSeconds` (a whole number above zero; leave it out for the default), `reputationScore`, `credentialStatus` and `parentCredential`. A field the sidecar does not know is a 400 that names it.

To sign under a grant, send the grant (or the grant chain, root first) as `parentCredential`. The sidecar checks the intent against it with the same rules the SDKs apply when they sign, builds the delegation links itself, and refuses anything outside the grant with the SDK's reason. It never signs links sent to it. For an action that spends, put the amount in the intent (`"amount": 50`). A grant with a spending cap needs it on every action, 0 for one that spends nothing.

To sign every credential under one grant, start the sidecar with `VOUCH_GRANT=grant.json` and leave `parentCredential` out. The file is read again for each request. While it is set, a request that brings a grant of its own gets a 403, and so does every request when the file cannot be used. When the intent names a `delegatee`, the answer is the whole grant chain (a JSON list, root first), so the helper can use it as it is.

A refusal is plain text with the reason. The `Vouch-Help` header says what to do next. When a grant is the problem, the `Vouch-Code` header has one fixed word, such as `scope_exceeds_parent`, spelled the same in every language, so your program can match on it. A header is left out when there is nothing to put in it.

### Desktop use

With `network.allowedOrigins` set, a request with any other `Origin` header is a 403 before anything runs, and every browser request needs the token (the sidecar makes one in `~/.vouch/sidecar-token` when none is set). With `signing.consent` on, the sidecar asks the person before it signs content for a page. `first-use` asks once per caller, and the question names the origin the browser sent. The dialog is `osascript` on macOS, a message box on Windows, and `zenity` or `kdialog` on Linux, with the terminal as the fallback and a refusal when there is nothing to ask with.

### Container

The image holds one binary on the distroless C runtime image and runs as a non-root user. Build it from the repository root (the build compiles the Rust core first):

```bash
docker build -f go-sidecar/Dockerfile -t vouch-sidecar .
```

Run this in the folder that holds the policy. It mounts that folder and the identity folder read-only:

```bash
docker run --rm -p 127.0.0.1:8877:8877 \
  --user "$(id -u):$(id -g)" -e HOME=/home/vouch \
  -e VOUCH_SIDECAR_TOKEN -e VOUCH_POLICY=/policy/vouch-policy.json \
  -v "$HOME/.vouch/keys:/home/vouch/.vouch/keys:ro" \
  -v "$PWD:/policy:ro" \
  ghcr.io/vouch-protocol/sidecar:latest --host 0.0.0.0
```

Inside a container the sidecar listens on all addresses for the port mapping to reach it, so it needs `VOUCH_SIDECAR_TOKEN`. In a Kubernetes pod, where the agent shares localhost with the sidecar, leave `--host` and the token out. Over plain http the SDK clients send a token only to a nearby sidecar: one on this machine, at a private address such as 172.18.0.2, or named by one word with no dot, such as `vouch-sidecar`. For a sidecar anywhere else, use an https address.

## Use it as a Go module

The module carries more than the sidecar:

- `signer`: sign and verify credentials on the Rust core. A verifier given no key source accepts a did:key issuer only once it is named (`WithPublicKey`, `WithKeyResolver`, `WithTrustedRootKeys` or `WithTrustedRoot`); `WithoutPinnedDidKey()` is for a host that decides issuer trust itself. `WithRequireSuites` names the proofs a credential must carry, and `WithSLHDSA128PublicKey` / `WithSLHDSA128KeyResolver` supply SLH-DSA keys. `WithDIDDocumentFetcher` reads a `did:web` DID document and `WithDIDLogFetcher` a `did:webvh` log: the keys come from there, and a post-quantum key listed there for signing makes that proof required. (`WithTrustedRoot` is new in 4.5.0; on 4.4.1 use `WithTrustedRoots`)
- `signer.LoadAgentIdentity(signer.Config{UseSaved: true})` opens the identity `vouch init` saved. `signer.AgentIdentityFromBackend` signs with a key held in a key service.
- The same thing has the same name in every Vouch Protocol SDK. In Go: `WithTrustedRoot` names who a chain may start from (one DID, or several), `VerifyDelegatedChainOptions.TrustedRoot` does it for a chain of devices, and `VerifyIdentityChainOptions.PinnedKeys` gives keys you already hold (new in 4.5.0; on 4.4.1 use `TrustedRoots`). `SignPostQuantum` signs with Ed25519 and ML-DSA-44 (new in 4.5.0; on 4.4.1 use `SignHybrid`), and with SLH-DSA too when the signer holds that key. `BuildAgentIdentityCredential` makes the credential that says who an agent is (new in 4.5.0; on 4.4.1 use `BuildAgentIdentity`), with one Ed25519 signature. `BuildProofSetOptions` holds the keys of a proof set. The first names keep working and give the same answer: `WithTrustedRoots`, `TrustedRoots`, `SignHybrid`, `BuildAgentIdentity`, `AgentIdentityOptions` and `BuildDualProofOptions`. Use one spelling of the trusted root in a call: a call that gives both is refused.
- `policy`: the policy file loader (`policy.Load`), with every section the other SDKs read, including `credential.requireSuites` and the `robotics` limits.
- `signer.Guard` (`p.Guard()` from a loaded policy, or `signer.NewGuard`): decides one call with the same steps and refusal words as the Python and TypeScript guards. `WithGuardDIDDocumentFetcher` and `WithGuardDIDLogFetcher` let it read the DID documents of the agents and grant issuers that your policy accepts. You give each a function that fetches from a URL. The function should use HTTPS only, follow no redirects, reach public addresses only, set a time limit and a size limit, and refuse a document that names a member twice (read the body, call `signer.CheckNoDuplicateKeys(body)`, then `json.Unmarshal`). `WithGuardKeyResolver` gives it one key for a DID, so it checks one signature with it.
- Stop an agent from code (new in 4.5.0): `g.Revoke(did)` stops an agent, or one grant, at this server, and `g.Unrevoke(did)` lets it in again. See below.
- `help`: what to do next after a refusal, and its fixed code. `help.CodeFor(reason, detail)` gives the code when there is one, and `help.RefusalCodes()` lists them all. `VerifyOutcome`, `FleetResult` and `GuardDecision` have a `Code` too. The one on `GuardDecision` can say more than the reason does, so keep it for your own log. Send a caller `help.CodeFor(d.Reason, d.Detail)`.
- `robotics`: the robotics profile on the core, with `VerifyLogStream` and `CheckNoForkStream` for long logs.
- `spiffe`: the SPIFFE bridge, built on go-spiffe. `IssueBinding` signs an agent's binding to the SPIFFE ID of its workload, `NewBindings` loads the bindings a server accepts, `PeerID` reads the mTLS peer's SPIFFE ID, a `PeerReader` (`NewPeerReader`) reads it from an HTTP request's client certificate, checked against the bundle of its own trust domain (never from a header), and `signer.WithGuardPeerCheck` makes the guard refuse a call from any other workload. A binding made here is byte for byte the one the Python SDK makes. See [docs/spiffe-bridge.md](../docs/spiffe-bridge.md).

### Stop an agent from code (new in 4.5.0)

Sometimes you need to stop one agent right away. Or one grant it was given. You can do it from your own Go code, the same way `vouch revoke` does it in the terminal:

```go
p, _ := policy.Load("vouch-policy.json")
g, _ := p.Guard()
done, err := g.Revoke("did:key:z6Mk...") // stop this agent
fmt.Println(done.Message)               // what happened, and how to undo it
g.Unrevoke("did:key:z6Mk...")           // let it in again
g.Revoked()                             // who is stopped now
g.Revoke(signer.GrantFile("grant.json")) // stop one grant, from its file

// In a script with no guard:
signer.Revoke("did:key:z6Mk...", "vouch-policy.json")
```

The change goes to the server's revoked list, the file next to the policy (or the one `checks.revokedList` names). Every guard reads that file again for each call, so the agent is refused from its next call on, in every process. To stop one grant, pass the grant itself (a map, or its JSON text), or its file as a `signer.GrantFile`. Plain text is always a DID, never a file name. A grant must carry its giver's signature, checked with the keys your policy pins, so a copy someone changed is refused. The Rust core writes the file with the same locks as `vouch revoke` in every language, so two programs never lose each other's change.

Only the server's owner makes these calls: no sidecar route reaches them. Status-list slots, which the computer that gave a grant publishes, stay with the terminal command `vouch revoke` on that computer.

### Audit trail of every decision (new in 4.5.0)

A guard writes down every decision it makes, allowed or refused, before its answer goes back. You do not have to turn it on. The trail is `vouch-audit.jsonl` next to the policy file, or in the current folder when the rules are written in code. When the guard starts, the log says where it records. Read the trail with `vouch history <DID>`.

```go
g, _ := p.Guard()                                    // records next to the policy file
g.AuditPath()                                        // where it records, "" when off

p.Guard(signer.WithAudit(signer.Audit{Off: true}))   // record nothing
p.Guard(signer.WithAudit(signer.Audit{File: "logs/audit.jsonl", Required: true}))
```

- An entry holds the time, the agent's DID, the action, what it acts on, the decision, the reason for a refusal, the credential's id and the policy's id. It never holds a tool call's arguments, a request body or a credential.
- The policy can say the same with `"audit": false`, `"audit": {"file": "logs/audit.jsonl"}` or `"audit": {"required": true}`. The setting in code wins.
- When the default place cannot be written, as in a read-only container, the guard keeps serving and the log says how to fix it. A file you named that cannot be written stops the guard from starting. With `Required`, a call whose entry cannot be written is refused with `audit not written`.
- Several processes, in any language, can share one trail: every writer takes the same lock.
- The signing sidecar signs for its agent and makes no guard decisions, so it writes no trail of its own.

## Audit trail, history and actions that wait

Keep a log where a changed or missing line shows, look back at what an agent
did, pass on a permission with limits, and make a big action wait so a person
can stop it. The answers are the same as in Python.

```go
trail, err := signer.OpenAuditTrail("audit.jsonl", "", "")
if err != nil {
	log.Fatal(err)
}
_, err = trail.Append(signer.AuditEntry{Action: "pay", Actor: "did:web:agent.example", Resource: "invoice-7"})
```

## Test

```bash
bash build-native.sh
go vet ./...
go test ./...
```

The Python and TypeScript tests that start the real sidecar build it first and set `VOUCH_SIDECAR_BIN`.

## Budgets, pacing, reputation and task limits

New in the next release. Give an agent a spending budget, keep its total across a restart, hold a training run to an agreed pace, score an agent from signed receipts, and limit each tool call of a task. The names match Python's, and so do the refusal words.

Start with `signer.NewBudgetVerifier`, `signer.NewFileLimitStore`, `signer.NewPaceKeeper`, `signer.NewReputationEngine`, `signer.CompileTask`, `signer.NewTaskGrantGuard`, `signer.NewIssuingEpochs`. The guide is at https://vouch-protocol.org/help/#limits-every-language

`signer.NewFileLimitStore` keeps totals over a restart on Linux and macOS. It does not open on Windows, because there it cannot check who else may change the file. Use `signer.NewMemoryLimitStore` there, or keep the file on Linux or macOS.

Also new in the next release: a signed list of an operator's devices. Start with `signer.EnrollCensusDevice` and `signer.BuildCensus`.

Also new in the next release: the rest of the pacing checks, from proven ordering to proof of restraint. Start with `signer.ProvePosition`, `signer.CheckPipelineStep`, `signer.CheckAdvancement`, `signer.RegisterConcern`, `signer.DecideStepAdmission`, `signer.CheckRedlineOrdering`, `signer.CollectDisclosureRound`, `signer.AuthorizeOversightStep`, `signer.AdmitWorkload`, `signer.AttestRestraint`.
