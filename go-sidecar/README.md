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

Run `build-native.sh` again after the core changes. A `go build` before it stops with an error that says to run it. To build for another platform, set `CARGO_BUILD_TARGET` to the Rust target and build Go with the matching `CC`, `GOOS` and `GOARCH`.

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
| `--key` | `VOUCH_KEY` | Where the key is: a Multikey key file, `kms:aws:<key>`, `kms:gcp:<key version>`, the key itself, or `ephemeral[:<domain>]`. `--key` wins |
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
| `POST /sign/content` | A signature over page content, for a web page or a browser extension (only with `signing.consent` on) |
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

To sign every credential under one grant, start the sidecar with `VOUCH_GRANT=grant.json` and leave `parentCredential` out. The file is read again for each request. While it is set, a request that brings a grant of its own gets a 403, and so does every request when the file cannot be used. When the intent names a `delegatee`, the answer is the whole grant chain (a JSON list, root first), so the helper can use it as it is. The `delegatee` can be the agent's DID or the line `vouch whoami --keys` prints. With the line, the grant names the agent's ML-DSA key, and a server that trusts you needs no pin for that agent.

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

### Heartbeats from the sidecar

The sidecar can send heartbeats to a vitals service by itself. Name the service in the policy:

```json
{ "heartbeat": { "vitals": ["did:key:z6Mk..."], "client": { "vitals": "https://vitals.example.com", "interval": "60s" } } }
```

It then sends a signed heartbeat every interval, signed with both of its keys, Ed25519 and ML-DSA, unless `signing.hybrid` is false (new in 5.1.0). A heartbeat carries facts only: how many requests the sidecar signed since the last one (`apiCalls`) and when it signed the last (`lastCallAt`). It carries no score and no judgment.

So a live pass from these heartbeats says one thing: the sidecar is running and still holds its key. It does not say the agent behind the sidecar behaves. The sidecar signs what the agent asks for, within the policy, and the guards and the policy rules are what decide whether a call goes ahead.

Signing never waits for a heartbeat. When the vitals service is down or refuses, the sidecar keeps signing and tries again after a short wait that grows with each failure (about 1 second, then 2, 4 and so on) up to one interval. Once its last live pass ends, guards that ask for a live pass refuse its calls until a heartbeat gets through again. It never follows a redirect. The vitals service's DID must be pinned in `heartbeat.vitals`, as its only entry: the sidecar never asks the service who it is, and does not start without it, or with several DIDs listed there. A did:web service also needs its key in `trust.keys`. A live pass carries two signatures, so pin the service's ML-DSA key there too, as `"mldsa": "u..."` (it prints it with `vouch whoami --mldsa-key`), or set `credential.requirePostQuantum` to false for a service on an older version. A live pass that does not check out against those keys is not used. `GET /health` shows how it is going under `heartbeat`: the last heartbeat, the last live pass and when it ends, how many tries failed and why the last one did. The current live pass is there too, as `livePass`, for the agent to send with its calls. Set the interval to the vitals service's own: a longer one lets the session lapse between heartbeats. With no `heartbeat.client`, the sidecar sends nothing, as before. Give each sidecar its own key: two sidecars that share one key and both send heartbeats look to the vitals service like a copied key.

Each session makes a session key in memory and names it in its signed first heartbeat, so a job pass from the vitals service can name it. That first heartbeat also commits to a restart secret, which no heartbeat shows. The sidecar keeps its last session and that secret in `~/.vouch/keys/lineage`, readable only by you, under a lock. After a restart, the new session names the last one and shows its secret, so the vitals service knows the same sidecar goes on and gives it job passes at once. The folder must be writable (`VOUCH_DIR` moves it), or the sidecar does not start. A copy of the key running somewhere else has neither: when the vitals service sees two sessions of one key at once, it stops job passes for that key until the owner lifts the stop. A second sidecar with the same key and `heartbeat.client` on the same computer does not start. A copy of the whole `~/.vouch/keys` folder, such as a restored backup, carries the secret too, and the vitals service catches it at the first heartbeat the original sends after it. A throwaway key (`VOUCH_KEY=ephemeral`) keeps nothing. `vouch sidecar` runs this same binary, so it works the same way there.

## Use it as a Go module

The module carries more than the sidecar:

- `signer`: sign and verify credentials on the Rust core. A verifier given no key source accepts a did:key issuer only once it is named (`WithPublicKey`, `WithKeyResolver`, `WithTrustedRootKeys` or `WithTrustedRoot`); `WithoutPinnedDidKey()` is for a host that decides issuer trust itself. `WithRequireSuites` names the proofs a credential must carry, and `WithSLHDSA128PublicKey` / `WithSLHDSA128KeyResolver` supply SLH-DSA keys. `WithDIDDocumentFetcher` reads a `did:web` DID document and `WithDIDLogFetcher` a `did:webvh` log: the keys come from there, and a post-quantum key listed there for signing makes that proof required.
- `signer.LoadAgentIdentity(signer.Config{UseSaved: true})` opens the identity `vouch init` saved. `signer.AgentIdentityFromBackend` signs with a key held in a key service.
- The same thing has the same name in every Vouch Protocol SDK. In Go: `WithTrustedRoot` names who a chain may start from (one DID, or several), `VerifyDelegatedChainOptions.TrustedRoot` does it for a chain of devices, and `VerifyIdentityChainOptions.PinnedKeys` gives keys you already hold. `SignPostQuantum` signs with Ed25519 and ML-DSA-44, and with SLH-DSA too when the signer holds that key. `BuildAgentIdentityCredential` makes the credential that says who an agent is, with an Ed25519 and an ML-DSA signature by default. `BuildProofSetOptions` holds the keys of a proof set.
- `policy`: the policy file loader (`policy.Load`), with every section the other SDKs read, including `credential.requireSuites` and the `robotics` limits.
- `signer.Guard` (`p.Guard()` from a loaded policy, or `signer.NewGuard`): decides one call with the same steps and refusal words as the Python and TypeScript guards. `WithGuardDIDDocumentFetcher` and `WithGuardDIDLogFetcher` let it read the DID documents of the agents and grant issuers that your policy accepts. You give each a function that fetches from a URL. The function should use HTTPS only, follow no redirects, reach public addresses only, set a time limit and a size limit, and refuse a document that names a member twice (read the body, call `signer.CheckNoDuplicateKeys(body)`, then `json.Unmarshal`). `WithGuardKeyResolver` gives it one key for a DID, so it checks one signature with it. `WithGuardAuthority` (new in sidecar 1.0.0) gives it your answer to "does the authority behind this call still stand?", which a tier that checks the authority epoch or asks for a live co-sign needs. An `*signer.AuthorityEpochs` can be that answer as it is.
- Stop an agent from code (new in sidecar 1.0.0): `g.Revoke(did)` stops an agent, or one grant, at this server, and `g.Unrevoke(did)` lets it in again. See below.
- `help`: what to do next after a refusal, and its fixed code. `help.CodeFor(reason, detail)` gives the code when there is one, and `help.RefusalCodes()` lists them all. `VerifyOutcome`, `FleetResult` and `GuardDecision` have a `Code` too. The one on `GuardDecision` can say more than the reason does, so keep it for your own log. Send a caller `help.CodeFor(d.Reason, d.Detail)`.
- `robotics`: the robotics profile on the core, with `VerifyLogStream` and `CheckNoForkStream` for long logs.
- `spiffe`: the SPIFFE bridge, built on go-spiffe. `IssueBinding` signs an agent's binding to the SPIFFE ID of its workload, with two proofs, Ed25519 and ML-DSA (`IssueOptions.MLDSAPrivateKey`, or `PostQuantum: signer.Bool(false)` for the Ed25519 proof alone), `NewBindings` loads the bindings a server accepts, `PeerID` reads the mTLS peer's SPIFFE ID, a `PeerReader` (`NewPeerReader`) reads it from an HTTP request's client certificate, checked by the Vouch Protocol core against the bundle of its own trust domain (never from a header; ECDSA P-256 or P-384, RSA of 2048 to 16384 bits or ML-DSA certificates, anything else refused by name), and `signer.WithGuardPeerCheck` makes the guard refuse a call from any other workload. An Ed25519-alone binding made here is byte for byte the one the Python SDK makes. See [docs/spiffe-bridge.md](../docs/spiffe-bridge.md).

### Stop an agent from code (new in sidecar 1.0.0)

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

### Audit trail of every decision (new in sidecar 1.0.0)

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

### Heartbeats and a vitals service

An agent sends a signed heartbeat every interval. A vitals service checks it and gives back a live pass. A refusal is a `*signer.HeartbeatRefused` that says why in plain words, the same words as every other Vouch Protocol SDK.

A heartbeat and a live pass each carry two signatures, Ed25519 and ML-DSA (new in 5.1.0). The vitals service checks the second one with the agent's ML-DSA key, so give it the agent's line (`agent.AgentLine()`, or what `vouch whoami --keys` prints) with `signer.WithAgentKeys`, or later with `v.TrustAgent(line)`. A heartbeat whose second key nobody gave is refused with `mldsa_key_missing`, and one with a single signature with `post_quantum_required`. An identity with no ML-DSA key is refused, with the command that adds one.

```go
line, err := agent.AgentLine()
v, err := signer.NewVitals(vitalsIdentity, signer.WithAgentKeys(line))
hb, err := agent.Heartbeat(v.DID())
livePass, err := v.Check(hb)

// Or keep a fresh pass on a timer:
err = agent.StartHeartbeats(v, time.Minute, nil)
pass := agent.LivePass()
agent.StopHeartbeats()
```

For a side still on 5.0.0, which reads one signature, say so on the newer side: `signer.HeartbeatOptions{PostQuantum: signer.Bool(false)}` (or `signer.HeartbeatSigning` in `StartHeartbeats`) for an agent, and `signer.WithVitalsSetting("postQuantum", false)` and `signer.WithVitalsSetting("requirePostQuantum", false)` for a vitals service. A session with a session key makes an ML-DSA key of its own beside it, in memory only, and names it in its first heartbeat (`session.SessionMLDSAKey()`).

A vitals service never gives a pass to a heartbeat from its own DID or key, so an agent cannot vouch for itself. `signer.NewHeartbeatSession` is the step-by-step form, and `signer.CanaryChain` the chain of secrets that links one heartbeat to the next. A program that holds a `*signer.Signer` and no identity (the sidecar does, when its key lives in a cloud key service) starts its session with `signer.NewSignerHeartbeatSession`. `session.RecordCalls(endpoint, count, at)` records many calls at once, and `session.Send(target, again)` sends one heartbeat and reads the answer, as the timer does.

## Check an HTTP request (new in 5.1.0)

This runs on your server, before the handler. The request must bring a credential in the `Vouch-Credential` header that names this action and this exact request. It gives the same answers as the Python and TypeScript guards, and the refusal to send back (401, 403, 413 or 503).

```go
h := signer.NewHTTPGuard(gate)
mux.Handle("POST /charge", h.Protect(chargeHandler, signer.HTTPRoute{Action: "charge"}))
```

Inside the handler, `signer.HTTPPassport(r.Context())` says who called. To answer yourself, call `h.Check(r, route)`. When TLS ends before your server, set `h.Scheme = "https"`.

To hold a spending cap to what a request spends, name the amount and say where it is:

```go
// POST /pay/5: the path says it.
mux.Handle("POST /pay/{total}", h.Protect(payHandler, signer.HTTPRoute{Action: "pay", Amount: "path:total"}))
// POST /charge with {"total": 5}: the JSON body says it.
mux.Handle("POST /charge", h.Protect(chargeHandler, signer.HTTPRoute{Action: "charge", Amount: "body:total"}))
```

A few things to know:

- Many servers stop a header at 8 KB, and a credential can be larger. So a request with a JSON body can carry it there, as `{"vouchProtocol": {"credential": {...}}, ...}`, with `livePass` and `sessionProof` beside it (new in 5.1.0). The credential then names the URL and `#sha256:` with the SHA-256 of the other members in canonical form (RFC 8785). A request that uses the body and a header is refused. On a route with its own `Resource` or with `UnboundBody`, the signature does not cover the body, so the guard does not look in it, and `LookedInBody` in the answer is false: use nothing from `vouchProtocol` there. Set `BodyCredential: true` to take a credential from the body there too. The guard then refuses a body it cannot read whole as JSON.
- What the credential must name is the whole path the client asked for. A router that takes a prefix off, such as `/admin`, still counts: a credential for `/x` does not open `/admin/x`.
- `path:total` is `r.PathValue("total")`, and `body:total` is a member of the JSON body. Write the place your handler reads. Plain `total` works too, and the guard then looks in the path, then in the JSON body, or in the query on a `GET`. When it reads the amount outside the path, it logs once what to write. For the query, write `query:total`, and read it with `r.URL.Query().Get("total")`. `r.FormValue` looks into a form first. A request that also says the amount somewhere else, or under a name such as `Total`, `[total]` or `order.total`, is refused.
- On another router, set the path value before the guard: `r.SetPathValue("total", chi.URLParam(r, "total"))`.
- Beside an amount in the URL, a body the guard cannot look into, such as an upload, is refused. Set `BodyHasNoAmount: true` when the handler never takes the amount from the body.
- On a route with an amount, the query and a form may each have at most 500 parts, and a `GET` has no body. Some servers read no further than that.
- In Echo, read a path value with `c.Param("id")`. `c.Bind` lets the query of a `GET`, or the body, write over it.
- Put `Protect` on each route, inside the mux, as above. Around the whole mux, or around middleware with the mux inside, the path parameters are not there yet. Write `path:total` for an amount in the path, and the guard refuses a request it cannot read it from.
- A resource such as `files/{path...}` could not work. `Protect` panics on it when your program starts, as the mux does for a bad pattern.

To read the caller's workload from its mTLS client certificate, set `h.PeerCertificate` to a `spiffe.PeerReader` and build the guard with `signer.WithGuardPeerCheck`.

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

## Use each feature from Go

Names marked (new in sidecar 1.0.0) are not in `sidecar-v0.8.0`.

### Install

You need Go, Rust and a C compiler. Run these from an empty folder:

```bash
git clone https://github.com/vouch-protocol/vouch
bash vouch/go-sidecar/build-native.sh
mkdir myagent && cd myagent
go mod init myagent
go mod edit -require=github.com/vouch-protocol/vouch/go-sidecar@v0.0.0 -replace=github.com/vouch-protocol/vouch/go-sidecar=../vouch/go-sidecar
```

Save a program as `main.go` in `myagent`, then run `go mod tidy && go run .`.

### Sign, verify, delegate and guard

Tell the guard both keys of the one at the start of the chain. Each grant names the keys of the agent it is for, when you give `Delegate` that agent's `AgentLine`. A company with fifty agents gives a server its own two keys, once.

(`NewAgentIdentity`, `Delegate`, `policy.NewRules` and its options are new in sidecar 1.0.0. `AgentLine` comes in the next version.)

```go
package main

import (
    "fmt"
    "log"

    "github.com/vouch-protocol/vouch/go-sidecar/policy"
    "github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func check(err error) {
    if err != nil {
        log.Fatal(err)
    }
}

// pin gives a policy both public keys of the boss. A did:key names only
// the Ed25519 key, so the ML-DSA key is pinned too.
func pin(a *signer.AgentIdentity) policy.RulesOption {
    ed, err := a.Signer().PublicKeyMultikey()
    check(err)
    ml, err := a.Signer().PublicKeyMLDSAMultikey()
    check(err)
    return policy.WithTrustKey(a.DID(), ed, ml)
}

func main() {
    // Sign and verify
    boss, err := signer.NewAgentIdentity("") // a new did:key
    check(err)
    own, err := boss.Sign(signer.SignOptions{Action: "read", Target: "files", Resource: "reports/q1"})
    check(err)
    // Each credential carries two signatures, Ed25519 and ML-DSA: give both keys
    ok, _, err := signer.VerifyWith(own, signer.WithPublicKey(boss.PublicKey()),
        signer.WithMLDSAPublicKey(boss.Signer().PublicKeyMLDSA()))
    check(err)
    fmt.Println(ok) // true

    // Delegate: the boss hands the helper a smaller permission
    helper, err := signer.NewAgentIdentity("")
    check(err)
    line, err := helper.AgentLine() // its name and its public keys
    check(err)
    grant, err := boss.Delegate(signer.DelegateOptions{
        Action: "read", Target: "files", Resource: "reports", To: line})
    check(err)
    cred, err := helper.Sign(signer.SignOptions{
        Action: "read", Target: "files", Resource: "reports/q3", ParentChain: grant})
    check(err)

    // Guard: only calls that start from the boss and match a rule may run
    g, err := policy.NewRules(policy.WithTarget("files"), policy.WithTrustedRoot(boss.DID()),
        pin(boss)).
        Allow("read", "reports/**").
        Guard(signer.WithAudit(signer.Audit{Off: true})) // leave this out to keep a record
    check(err)
    d := g.Check(cred, signer.GuardCall{Action: "read", Resource: "reports/q3"})
    fmt.Println(d.Allowed) // true
}
```

`d.Passport.KeyNamedBy` says who named the caller's second key, when the guard has it from a grant alone. An agent that your policy names itself needs a key you pinned, or one that the company's own grant names.

A `signer.GuardPolicy` that you write yourself, without a `policy.Policy`, should say in `RuleDIDs` which agents its rules name (an empty list for nobody). Without it, the guard takes a second key from the company's own grant and from no grant further down.

### Why a check failed, grant limits and exceptions

A failed check says which check it was. A policy can also cap how long a grant may last, and an `except` list leaves resources out of a rule. In code, `policy.WithSection("credential", map[string]any{"maxGrantLifetime": "1h"})` sets the same limit. Write an `except` list in the policy file.

(`WindowTime`, `credential.maxGrantLifetime`, `except`, `NewAgentIdentity` and `Delegate` are new in sidecar 1.0.0)

```go
package main

import (
    "encoding/json"
    "fmt"
    "log"
    "os"
    "time"

    "github.com/vouch-protocol/vouch/go-sidecar/policy"
    "github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func check(err error) {
    if err != nil {
        log.Fatal(err)
    }
}

// keysOf is one entry of a policy's trust.keys: both public keys of an agent.
func keysOf(a *signer.AgentIdentity) map[string]string {
    ed, err := a.Signer().PublicKeyMultikey()
    check(err)
    ml, err := a.Signer().PublicKeyMLDSAMultikey()
    check(err)
    return map[string]string{"ed25519": ed, "mldsa": ml}
}

func main() {
    boss, err := signer.NewAgentIdentity("")
    check(err)
    helper, err := signer.NewAgentIdentity("")
    check(err)

    // Why did a check fail? Verify as if an hour had passed.
    cred, err := boss.Sign(signer.SignOptions{
        Action: "read", Target: "files", Resource: "reports/q3", ValidSeconds: 60})
    check(err)
    later := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
    out, err := signer.VerifyWithOutcome(cred, signer.WithPublicKey(boss.PublicKey()),
        signer.WithMLDSAPublicKey(boss.Signer().PublicKeyMLDSA()), signer.WithNow(later))
    check(err)
    fmt.Println(out.Valid)        // false
    fmt.Println(out.Reason)       // which check failed
    fmt.Println(out.WindowTime)   // the signed end time
    fmt.Println(out.Cause)        // more detail for your log, when there is any
    fmt.Println(out.RevokedEntry) // set when your own revoked list refused it

    // A limit on how long a grant may last, and an "except" rule
    keys, err := json.Marshal(map[string]any{boss.DID(): keysOf(boss)}) // the grant names the helper's
    check(err)
    check(os.WriteFile("vouch-policy.json", []byte(`{
  "version": 1, "target": "files", "audit": false,
  "trust": {"roots": ["`+boss.DID()+`"], "keys": `+string(keys)+`},
  "credential": {"maxGrantLifetime": "1h"},
  "rules": [{"did": "*", "allow": [
    {"action": "read", "resource": "reports/**", "except": ["reports/private/**"]}
  ]}]
}`), 0o600))
    p, err := policy.Load("vouch-policy.json")
    check(err)
    g, err := p.Guard()
    check(err)

    line, err := helper.AgentLine()
    check(err)
    try := func(grantSeconds int, resource string) {
        grant, err := boss.Delegate(signer.DelegateOptions{
            Action: "read", Target: "files", Resource: "reports", To: line, ValidSeconds: grantSeconds})
        check(err)
        cred, err := helper.Sign(signer.SignOptions{
            Action: "read", Target: "files", Resource: resource, ParentChain: grant})
        check(err)
        d := g.Check(cred, signer.GuardCall{Action: "read", Resource: resource})
        fmt.Println(resource, d.Allowed, d.Reason, d.Detail)
    }
    try(600, "reports/q3")          // allowed
    try(600, "reports/private/pay") // refused: left out by "except"
    try(7200, "reports/q3")         // refused: the grant lasts too long
}
```

### The shorter blocks below

Each block below goes inside `main` of this file. Its first line lists the imports to add. `signer`, `policy` and the other Vouch Protocol packages start with `github.com/vouch-protocol/vouch/go-sidecar/`.

```go
package main

import "log"

func check(err error) {
    if err != nil {
        log.Fatal(err)
    }
}

func must[T any](v T, err error) T { check(err); return v }

func main() {
    // paste a block here
}
```

### Identity and keys

(new in sidecar 1.0.0: `NewAgentIdentity`, `LoadAgentIdentity`, `AgentIdentityFromBackend` and `Config.UseSaved`)

```go
// import: crypto/ed25519, fmt, os, signer
me := must(signer.NewAgentIdentity("")) // "" gives a did:key, a domain gives a did:web
must(me.Save("a long passphrase", ""))  // "" keeps it in ~/.vouch/keys

os.Setenv("VOUCH_KEY_PASSPHRASE", "a long passphrase")
saved := must(signer.LoadAgentIdentity(signer.Config{UseSaved: true, DID: me.DID()}))
fmt.Println(saved.DID() == me.DID()) // true

// VOUCH_KEY may hold a key file path or the private key itself
_, secret, _ := ed25519.GenerateKey(nil)
os.Setenv("VOUCH_KEY", must(signer.EncodeSecretMultikey("Ed25519", secret.Seed())))
fmt.Println(must(signer.LoadAgentIdentity(signer.Config{UseSaved: true})).DID())

// A key that stays in a key service: you give a sign function.
// Here a local key stands in for the service.
pub, priv, _ := ed25519.GenerateKey(nil)
remote := must(signer.AgentIdentityFromBackend(
    must(signer.DIDKeyFromEd25519(pub)), pub,
    func(input []byte) []byte { return ed25519.Sign(priv, input) }))
fmt.Println(remote.DID()) // signer.NewBackend does the same for a signer.Signer
```

### Sign and delegate

(new in sidecar 1.0.0: `NewAgentIdentity`, `Delegate`, `SignTools` and `McpSession`)

Grant resources are plain paths: a grant for `reports` covers `reports/q3`.

```go
// import: context, crypto/ed25519, encoding/json, fmt, signer
agent := must(signer.NewAgentIdentity(""))
cred := must(agent.Sign(signer.SignOptions{ // signer.Signer.Sign takes the same options
    Intent: map[string]any{"action": "pay", "target": "billing", "resource": "invoice/7", "amount": 40},
}))

// Hand another agent a smaller permission. It signs under that.
helper := must(signer.NewAgentIdentity(""))
limit := 100.0
chain := must(agent.Delegate(signer.DelegateOptions{
    Action: "read", Target: "files", Resource: "reports", To: helper.DID(), MaxSpend: &limit,
})) // signer.GrantChain joins grants you already hold
under := must(helper.Sign(signer.SignOptions{
    Intent:      map[string]any{"action": "read", "target": "files", "resource": "reports/q3", "amount": 0},
    ParentChain: chain,
}))
fmt.Println(cred["issuer"], under["issuer"])

// Sign every call an agent's tools make
tools := must(signer.SignTools(agent, map[string]signer.ToolFunc{
    "read_file": func(ctx context.Context, args, credential map[string]any) (any, error) {
        return "ok", nil
    },
}, signer.SignToolsOptions{Target: "files"}))
fmt.Println(must(tools["read_file"](context.Background(), map[string]any{"path": "a.txt"})))

// Sign and send one MCP tool call. McpSession wraps your own MCP connection.
// The server says what to sign for each tool it guards.
session := &signer.McpSession{
    ListTools: func(ctx context.Context, cursor string) (json.RawMessage, error) {
        return json.RawMessage(`{"tools":[{"name":"read_file","inputSchema":{"type":"object"},"_meta":{"com.vouch-protocol/intent":{"arguments":"all"}}}]}`), nil
    },
    CallTool: func(ctx context.Context, r signer.ToolRequest) (json.RawMessage, error) {
        return json.RawMessage(`{"content":[]}`), nil // send r to the server here
    },
}
fmt.Println(string(must(agent.Call(context.Background(), session, "read_file",
    map[string]any{"path": "a.txt"}, signer.CallOptions{Target: "files"}))))

// Put a signature on any JSON document, and check it
pub, priv, _ := ed25519.GenerateKey(nil)
doc := map[string]any{"note": "hello"}
doc["proof"] = must(signer.BuildDataIntegrityProof(doc, signer.BuildProofOptions{
    PrivateKey: priv, VerificationMethod: "did:web:example.com#key-1"}))
fmt.Println(must(signer.VerifyDataIntegrityProof(doc, pub)))
```

### Verify

(new in sidecar 1.0.0: `NewAgentIdentity`, `Delegate`, `CheckStructureOnly` and `SafeFetchJSON`)

```go
// import: context, fmt, signer, sign (github.com/cloudflare/circl/sign)
agent := must(signer.NewAgentIdentity(""))
cred := must(agent.Sign(signer.SignOptions{Action: "read", Target: "files", Resource: "reports/q3"}))

// Name the issuer you accept. Each credential is accepted once.
store := signer.NewMemoryReplayStore(10000) // or your own signer.ReplayStore
opts := []signer.VerifyOption{signer.WithPublicKey(agent.PublicKey()),
    signer.WithMLDSAPublicKey(agent.Signer().PublicKeyMLDSA()), signer.WithReplayStore(store)}
ok, passport, err := signer.VerifyWith(cred, opts...)
check(err)
// The passport (*signer.CredentialPassport) says what the credential says
fmt.Println(ok, passport.Action(), passport.Target(), passport.Resource(), passport.Issuer)
again, _, _ := signer.VerifyWith(cred, opts...)
fmt.Println(again) // false

// Shape only. This does not mean you can trust it.
shape := must(signer.CheckStructureOnly(cred, "reports/q3"))
fmt.Println(shape.Valid, shape.Reason) // no passport: nothing is proven

// Accept an agent whose permission starts from someone you trust
owner := must(signer.NewAgentIdentity(""))
helper := must(signer.NewAgentIdentity(""))
chain := must(owner.Delegate(signer.DelegateOptions{
    Action: "read", Target: "files", Resource: "reports", To: helper.DID()}))
under := must(helper.Sign(signer.SignOptions{
    Action: "read", Target: "files", Resource: "reports/q4", ParentChain: chain}))
// The ML-DSA keys of the signer and of whoever granted the permission
mlKeys := map[string]sign.PublicKey{
    helper.DID(): helper.Signer().PublicKeyMLDSA(), owner.DID(): owner.Signer().PublicKeyMLDSA()}
ok, _, err = signer.VerifyWith(under,
    signer.WithPublicKey(helper.PublicKey()),
    signer.WithMLDSAPublicKey(mlKeys[helper.DID()]),
    signer.WithMLDSAKeyResolver(func(did string) (sign.PublicKey, error) { return mlKeys[did], nil }),
    signer.WithTrustedRoot(owner.DID()))
fmt.Println(ok, err)

// Get JSON from the web safely: HTTPS only, public hosts only, size limits
_, err = signer.SafeFetchJSON(context.Background(), "http://127.0.0.1/list.json")
fmt.Println("refused:", err)
```

### Guard

(new in sidecar 1.0.0: `NewAgentIdentity`, `policy.NewRules` and its options, `GuardFunction`, `CallResource`, the tool call and agent card checks, and the Hasura hook)

A guard answers one question: may this call run?

```go
// import: context, fmt, net/http, signer, policy
agent := must(signer.NewAgentIdentity(""))
// Both public keys of the agent: a did:key names only the Ed25519 one
edKey := must(agent.Signer().PublicKeyMultikey())
mlKey := must(agent.Signer().PublicKeyMLDSAMultikey())
// The same file format as vouch-policy.json, here built in code
g := must(policy.NewRules(
    policy.WithTarget("billing"), policy.WithIssuers(agent.DID()),
    policy.WithTrustKey(agent.DID(), edKey, mlKey),
).Allow("pay", "invoice/**", policy.ForDID(agent.DID())).Guard(
    signer.WithGuardLog(func(line string, d signer.GuardDecision) {}),
))
sign := func(action, resource string) map[string]any {
    return must(agent.Sign(signer.SignOptions{Action: action, Target: "billing", Resource: resource}))
}

// Decide one call
d := g.Check(sign("pay", "invoice/1"), signer.GuardCall{Action: "pay", Resource: "invoice/1"})
fmt.Println(d.Allowed)
d = g.Check(sign("pay", "payroll"), signer.GuardCall{Action: "pay", Resource: "payroll"})
fmt.Println(d.Allowed, d.Reason) // the rules refuse it
fmt.Println(g.Check(nil, signer.GuardCall{Action: "pay"}).Reason == signer.GuardReasonNoCredential)

// A guard in front of a plain function
type Pay struct {
    Invoice string `json:"invoice"`
}
pay := must(signer.GuardFunction(g, signer.FunctionOptions{Action: "pay", Resource: "invoice/{invoice}"},
    func(ctx context.Context, a Pay) (string, error) { return "paid " + a.Invoice, nil }))
fmt.Println(pay(context.Background(), sign("pay", "invoice/2"), Pay{Invoice: "2"}))

// What a call must name as its resource
fmt.Println(must(signer.CallResource(map[string]any{"invoice": "3"}, "invoice/{invoice}")))

// An MCP tools/call, with the credential in _meta
mcp := g.CheckToolCall(map[string]any{
    "name": "pay", "arguments": map[string]any{"invoice": "4"},
    "_meta": map[string]any{"com.vouch-protocol/credential": sign("pay", "invoice/4")},
}, signer.ToolCallOptions{Resource: "invoice/{invoice}"})
fmt.Println(mcp.Allowed)

// A tool call in the OpenAI API shape
call := map[string]any{"type": "function", "function": map[string]any{
    "name": "pay", "arguments": `{"invoice":"5"}`}}
oa := g.CheckOpenAIToolCall(call, sign("pay", "invoice/5"), signer.OpenAIToolCallOptions{Resource: "invoice/{invoice}"})
fmt.Println(oa.Allowed)

// A signed A2A agent card (this one carries no credential, so it is refused)
// A card that lists signer.A2AExtensionURI has its credential in that entry.
card := []byte(`{"name":"Helper","url":"https://helper.example.com/a2a"}`)
fmt.Println(g.CheckAgentCard(card, false).Reason)

// Sign a card of your own, exactly as you will serve it. Every address in it must be yours.
mine := must(agent.SignAgentCard(card, signer.AgentCardOptions{}))
fmt.Println(mine["vouchCredential"] != nil)

// Hasura: give a role to a request whose credential passes the guard
hook := must(signer.NewHasuraWebhook(g, signer.HasuraOptions{
    Resource: "https://api.example.com/v1/graphql",
    Roles:    signer.RoleMapping{DIDRoles: map[string]string{agent.DID(): "accountant"}},
}))
http.Handle("/hasura-auth", hook)
```

### More checks a guard can make

(new in sidecar 1.0.0: `NewAgentIdentity`, `policy.NewRules` and the revocation registry)

A revocation registry, grant epochs, a SPIFFE workload check and a live session.

```go
// import: context, crypto/ed25519, fmt, time, signer, policy, spiffe,
// github.com/cloudflare/circl/sign
agent := must(signer.NewAgentIdentity(""))
ownerKey, ownerPriv, _ := ed25519.GenerateKey(nil)
ownerMLDSA, ownerMLDSAPriv, _ := signer.GenerateMLDSAKey("") // the second key
owner := must(signer.DIDKeyFromEd25519(ownerKey))

// Refuse a DID that a revocation registry lists
registry := signer.NewRevocationRegistry(signer.NewMemoryRevocationStore(), nil)
must(registry.Revoke(context.Background(), agent.DID(), "key lost", owner, time.Time{}))

// Cancel every permission given before a moment: the authority publishes
// a signed AuthorityState with a higher epoch. It carries two signatures
epochs := must(signer.NewAuthorityEpochs(map[string]ed25519.PublicKey{owner: ownerKey},
    signer.AuthorityChecking{MLDSAKeys: map[string]sign.PublicKey{owner: ownerMLDSA}}))
state := must(signer.BuildAuthorityState(signer.BuildAuthorityStateOptions{
    IssuerDID: owner, AuthorityEpoch: 2, ValidSeconds: 300}))
state["proof"] = must(signer.BuildDualProof(state, signer.BuildProofSetOptions{
    Ed25519PrivateKey: ownerPriv, MLDSAPrivateKey: ownerMLDSAPriv,
    Ed25519VerificationMethod: signer.SignerVerificationMethod(owner),
    MLDSAVerificationMethod:   owner + "#key-mldsa44-1"}))
must(epochs.Publish(state))

// Tie a caller's workload (SPIFFE ID) to its credential
bindings := must(spiffe.NewBindings(nil, spiffe.BindingsOptions{})) // load yours with spiffe.LoadBindings

g := must(policy.NewRules(policy.WithTarget("billing"), policy.WithIssuers(agent.DID()),
    policy.WithTrustKey(agent.DID(), must(agent.Signer().PublicKeyMultikey()),
        must(agent.Signer().PublicKeyMLDSAMultikey()))).
    Allow("pay", "invoice/**", policy.ForDID(agent.DID())).Guard(
    signer.WithGuardRevocationRegistry(registry),
    signer.WithGuardEpochs(epochs),
    signer.WithGuardPeerCheck(bindings),
    // for tiers that need a live session
    signer.WithGuardLastPulse(func(issuer string) string { return "2026-01-01T00:00:00Z" }),
)) // signer.NewGuard takes the same options
cred := must(agent.Sign(signer.SignOptions{Action: "pay", Target: "billing", Resource: "invoice/1"}))
d := g.Check(cred, signer.GuardCall{Action: "pay", Resource: "invoice/1"})
fmt.Println(d.Allowed, d.Reason, d.Detail)
```

### Policy

(new in sidecar 1.0.0: `NewAgentIdentity`, the `help` package, and `Revoke` and `Unrevoke`)

```go
// import: fmt, os, signer, policy, help
agent := must(signer.NewAgentIdentity(""))
edKey := must(agent.Signer().PublicKeyMultikey())
mlKey := must(agent.Signer().PublicKeyMLDSAMultikey())
os.WriteFile("vouch-policy.json", []byte(`{
  "version": 1, "target": "billing",
  "trust": {"issuers": ["`+agent.DID()+`"],
    "keys": {"`+agent.DID()+`": {"ed25519": "`+edKey+`", "mldsa": "`+mlKey+`"}}},
  "rules": [{"did": "*", "allow": [{"action": "pay", "resource": "invoice/**"}]}]
}`), 0o600)

p, err := policy.Load("vouch-policy.json") // lists every mistake at once
check(err)
g := must(p.Guard())

// Ask the rules alone, for a caller you have already verified
rules := p.SignerRules(agent.DID(), true)
fmt.Println(rules.Check(agent.DID(), "pay", "billing", "invoice/1"))

// The revoked list next to the policy
fmt.Println(p.RevokedList().Check())

// Stop an agent from code, then let it in again (new in sidecar 1.0.0)
must(g.Revoke(agent.DID()))
cred := must(agent.Sign(signer.SignOptions{Action: "pay", Target: "billing", Resource: "invoice/1"}))
d := g.Check(cred, signer.GuardCall{Action: "pay", Resource: "invoice/1"})

// What to do next after a no
advice, _ := help.For(d.Reason, d.Detail)
code, _ := help.CodeFor(d.Reason, d.Detail) // "" when there is no fixed code
fmt.Println(d.Reason, "|", code, "|", advice)
must(g.Unrevoke(agent.DID()))
```

### Status lists, devices and chains

(new in sidecar 1.0.0: `NewAgentIdentity`)

```go
// import: fmt, time, signer, attenuation, sign (github.com/cloudflare/circl/sign)
root := must(signer.NewAgentIdentity(""))
device := must(signer.NewAgentIdentity(""))

// A signed list of cancelled credentials
list := must(signer.NewStatusList("https://example.com/status/1", "revocation", 131072))
index := must(list.AllocateIndex())
check(list.Revoke(index))
listCred := must(signer.BuildStatusListCredential(signer.BuildStatusListCredentialOptions{
    IssuerDID: root.DID(), StatusList: list}))
listCred = must(root.Signer().AttachHybridProof(listCred)) // Ed25519 and ML-DSA

cred := must(root.Sign(signer.SignOptions{Action: "read", Target: "files", Resource: "a",
    CredentialStatus: must(signer.BuildStatusListEntry(signer.BuildStatusListEntryOptions{
        StatusListCredential: list.StatusListID(), StatusListIndex: index}))}))
res := signer.CheckCredentialStatus(cred, signer.StatusCheckOptions{
    Fetch:     func(url string) (map[string]any, error) { return listCred, nil },
    IssuerKey:      root.PublicKey(),
    IssuerMLDSAKey: root.Signer().PublicKeyMLDSA(),
})
fmt.Println(res.OK, res.Reason) // false: revoked

// Devices: enroll, check offline, cancel one
grant := must(signer.EnrollDevice(root.Signer(), signer.EnrollDeviceOptions{
    DeviceDID: device.DID(), Action: "read", Target: "files", Resource: "cam/1"}))
devices := signer.NewDeviceRegistry()
devices.Enroll(device.DID(), grant)
leaf := must(device.Sign(signer.SignOptions{Action: "read", Target: "files", Resource: "cam/1",
    ParentChain: []map[string]any{grant}}))
keys := map[string][]byte{root.DID(): root.PublicKey()}
// A did:key names only the Ed25519 key, so pin each ML-DSA key too.
// RequirePostQuantum: signer.Bool(false) accepts Ed25519-only chains.
mldsa := map[string]sign.PublicKey{root.DID(): root.Signer().PublicKeyMLDSA(), device.DID(): device.Signer().PublicKeyMLDSA()}
out := signer.VerifyDelegatedChain([]map[string]any{grant, leaf}, signer.VerifyDelegatedChainOptions{
    TrustedRoot: keys, MLDSAKeys: mldsa, Revoked: devices.IsRevoked})
fmt.Println(out.OK, out.Reason)
devices.Revoke(device.DID())
out = signer.VerifyDelegatedChain([]map[string]any{grant, leaf}, signer.VerifyDelegatedChainOptions{
    TrustedRoot: keys, MLDSAKeys: mldsa, Revoked: devices.IsRevoked})
fmt.Println(out.OK, out.Reason)

// Each permission in a chain must be no wider than the one before
links := leaf["credentialSubject"].(map[string]any)["delegationChain"].([]any)
verdict := attenuation.ValidateChain(links, []string{root.DID()}, nil, nil,
    time.Now().UTC().Format("2006-01-02T15:04:05Z"), 30)
fmt.Println(verdict["valid"], verdict["code"])
```

### Live pass and authority

(new in sidecar 1.0.0: `VerifyLivePass` and `LivePassOptions`)

This block reads the files you were sent: `live-pass.json` (a live pass from a vitals service you trust), `proof.json` (a proof that one key signed two versions of a session), and the ML-DSA keys of the service and of the agent (`vitals-mldsa-key.txt`, `agent-mldsa-key.txt`, each a `u...` Multikey).

```go
// import: crypto/ed25519, encoding/json, fmt, os, time, signer
// Check a live pass you were handed. Name the vitals services you trust.
var livePass map[string]any
check(json.Unmarshal(must(os.ReadFile("live-pass.json")), &livePass))
at := must(signer.ParseProtocolTime("2026-03-01T12:00:30Z"))            // use time.Now() in real code
service := livePass["issuer"].([]any)[0].(string)
vitals := map[string]string{service: ""} // "" for did:key
// A live pass has two signatures: the service's ML-DSA key checks the second
// (it prints it with vouch whoami --mldsa-key).
mldsa := map[string]string{service: string(must(os.ReadFile("vitals-mldsa-key.txt")))}
verdict := must(signer.VerifyLivePass(livePass, vitals, signer.LivePassOptions{Now: at, MLDSAKeys: mldsa}))
fmt.Println(verdict.OK, verdict.Reason)
trust := must(signer.EvaluateTrust(livePass, 0.5, at))
fmt.Println(trust.Trust, trust.Passed)

// Prove that one key signed two versions of a session
var proof map[string]any
check(json.Unmarshal(must(os.ReadFile("proof.json")), &proof))
agentKey := must(signer.Ed25519FromDIDKey(proof["agent"].(string)))
agentMLDSAKey := string(must(os.ReadFile("agent-mldsa-key.txt"))) // its heartbeats have two signatures
fmt.Println(signer.VerifyEquivocationProof(proof, agentKey, signer.RecordChecking{MLDSAPublicKey: agentMLDSAKey}))

// Sign and check a statement of whether an authority still stands
pub, priv, _ := ed25519.GenerateKey(nil)
boss := must(signer.DIDKeyFromEd25519(pub))
state := must(signer.BuildAuthorityState(signer.BuildAuthorityStateOptions{
    IssuerDID: boss, AuthorityEpoch: 1, ValidSeconds: 300}))
state["proof"] = must(signer.BuildDataIntegrityProof(state, signer.BuildProofOptions{
    PrivateKey: priv, VerificationMethod: signer.SignerVerificationMethod(boss)}))
result := must(signer.VerifyAuthorityState(state, pub, time.Now().UTC().Format(time.RFC3339), 30))
fmt.Println(result.IsValid(), must(signer.ReadAuthorityStatus(state)))
```

### Records and reasoning

(new in sidecar 1.0.0: the audit trail, commitments, capabilities and waiting actions in this block)

The first part opens `audit.jsonl`. The package `rand` here is `crypto/rand`.

Every signed record carries two signatures (new in 5.1.0), Ed25519 and ML-DSA, and a check needs both of the signer's public keys. To sign with one, say `"postQuantum": false`. To read a record made with 5.0.0 or older, say `"requirePostQuantum": false`. Functions that take options instead of a map have the same two settings: `signer.RecordSigning{PostQuantum: signer.Bool(false)}` and `signer.RecordChecking{RequirePostQuantum: signer.Bool(false)}`.

```go
// import: crypto/ed25519, crypto/rand, encoding/base64, encoding/json, fmt, time, signer
// A log where a changed or missing line shows
trail := must(signer.OpenAuditTrail("audit.jsonl", "", ""))
must(trail.Append(signer.AuditEntry{Action: "pay", Actor: "did:web:agent.example", Resource: "invoice-7"}))
fmt.Println(must(trail.Verify("", ""))["ok"])

// These calls take and give maps, with the same names in every language.
// A signer is a DID, a key id, a 32 byte seed, an ML-DSA key pair and a time.
seed := make([]byte, ed25519.SeedSize)
rand.Read(seed)
pub := base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
did := "did:web:agent.example"
mlPub, mlKey, _ := signer.GenerateMLDSAKey("") // the second key
mlRaw, mlSecret := must(mlPub.MarshalBinary()), must(mlKey.MarshalBinary())
mldsa := must(signer.EncodeMLDSAPublic(mlRaw)) // what a checker is given
me := map[string]any{"did": did, "verificationMethod": did + "#key-1",
    "seed": base64.StdEncoding.EncodeToString(seed),
    "mldsaSecretKey": base64.StdEncoding.EncodeToString(mlSecret),
    "mldsaPublicKey": base64.StdEncoding.EncodeToString(mlRaw), "created": time.Now().UTC().Format(time.RFC3339)}
now := me["created"].(string)
text := func(r map[string]any) string { // the signed document as JSON text
    if s, ok := r["document"].(string); ok {
        return s
    }
    return string(must(json.Marshal(r["document"])))
}

// Say what you expect before an action, and sign what came of it after
commit := must(signer.CommitOutcome(map[string]any{"signer": me, "claim": map[string]any{"price": 10},
    "settlement": map[string]any{"method": "oracle", "resolutionCriteria": "close"}}))
attested := must(signer.AttestOutcome(map[string]any{"signer": me, "commitment": text(commit),
    "outcome": map[string]any{"price": 11}, "secret": commit["secret"]}))
fmt.Println(must(signer.VerifyAttestation(map[string]any{"attestation": text(attested),
    "publicKey": pub, "mldsaPublicKey": mldsa, "commitment": text(commit),
    "committerPublicKey": pub, "committerMldsaPublicKey": mldsa}))["ok"])

// A permission with limits, checked against what is asked
link := must(signer.BuildCapability(map[string]any{"signer": me, "to": "did:web:helper.example",
    "attenuation": map[string]any{"action": []any{"pay"}},
    "caveats": []any{map[string]any{"id": "c1", "type": "value_ceiling",
        "params": map[string]any{"field": "amount", "max": 100}}},
    "validFrom": now, "now": now}))
multikey := must(signer.EncodeEd25519Public(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)))
keyOf := func(string) (string, error) { return multikey, nil }
mldsaKeyOf := func(string) (string, error) { return mldsa, nil }
revoked := func(string) (bool, error) { return false, nil }
for _, amount := range []int{50, 500} {
    got := must(signer.VerifyCapability(map[string]any{"chain": []any{text(link)},
        "context":    map[string]any{"action": "pay", "amount": amount},
        "rootIssuer": did, "now": now}, keyOf, revoked, mldsaKeyOf))
    fmt.Println(amount, got["ok"])
}

// Make a big action wait, so a person can stop it
intent := must(signer.CommitIntent(map[string]any{"signer": me,
    "intent":             map[string]any{"action": "wire", "target": "bank"},
    "reversibilityClass": "irreversible-financial", "minSeconds": 1,
    "vetoAuthorities": []any{did}, "opensAt": now}))
time.Sleep(2 * time.Second)
later := time.Now().UTC().Format(time.RFC3339)
done := must(signer.Execute(map[string]any{"signer": me, "intentCredential": text(intent),
    "intentPublicKey": pub, "intentMldsaPublicKey": mldsa, "closedAt": later}))
ask := map[string]any{"executeCredential": text(done), "intentCredential": text(intent),
    "executorPublicKey": pub, "executorMldsaPublicKey": mldsa,
    "intentPublicKey": pub, "intentMldsaPublicKey": mldsa, "now": later,
    "seenAt": now} // when you first saw the announcement, by your own clock
fmt.Println(must(signer.CheckExecution(ask))["ok"])
veto := must(signer.VetoIntent(map[string]any{"signer": me, "intentCredential": text(intent),
    "intentPublicKey": pub, "intentMldsaPublicKey": mldsa, "validFrom": now}))
ask["vetoes"], ask["vetoPublicKeys"] = []any{text(veto)}, map[string]any{did: pub}
ask["vetoMldsaPublicKeys"] = map[string]any{did: mldsa}
fmt.Println(must(signer.CheckExecution(ask)))
```

### Sealed reasons

A reasoned action and an escrow receipt carry two separate proofs, Ed25519 and ML-DSA, and each check needs both. `PostQuantum: signer.Bool(false)` signs with Ed25519 alone, and `RequirePostQuantum: signer.Bool(false)` accepts such a record when you hold no ML-DSA key for its signer.

```go
// import: crypto/ed25519, fmt, time, signer
pub, priv, _ := ed25519.GenerateKey(nil)
did := "did:web:agent.example"
mlPub, mlKey, _ := signer.GenerateMLDSAKey("") // ML-DSA-44, for the second proof
// Seal the reason for an action when you sign it, and check the seal later
intent := map[string]any{"action": "pay", "target": "billing", "resource": "invoice/7"}
anchor := must(signer.EvidenceAnchor("the invoice is due", "invoice-7", map[string]any{"due": true}, "", ""))
why := must(signer.BuildJustification(intent, []map[string]any{anchor}, nil))
cred := must(signer.SignReasonedAction(priv, did, did+"#key-1", intent, why,
    time.Now().UTC().Format(time.RFC3339), "urn:uuid:1d4b9c1e-0000-4000-8000-000000000001",
    signer.SignReasonedActionOptions{MLDSAKey: mlKey}))
ok, subject := signer.VerifyReasonedAction(cred, pub, nil, false, signer.RecordCheckOptions{MLDSAKey: mlPub})
fmt.Println(ok)
fmt.Printf("%q\n", signer.VerifyJustification(why, subject, func(ref string) any {
    return map[string]any{"due": true}
})) // "" means the revealed reason matches
```

### Recovery and threshold signing

```go
// import: crypto/ed25519, encoding/base64, fmt, signer
// Split an identity between 3 people. Any 2 bring it back.
me := must(signer.GenerateIdentity("example.com"))
shares := must(signer.SplitIdentity(me.Seed, 2, 3))
back := must(signer.RecoverIdentity(shares[:2], me.DID))
fmt.Println(back.DID == me.DID)

// Sign as a group: 2 of 3 make one normal Ed25519 signature
group := must(signer.ThresholdGenerateKey(2, 3))
msg := []byte("release invoice 7")
nonces, commits := map[string]string{}, map[string]string{}
for _, k := range group.Shares[:2] {
    r := must(signer.ThresholdCommit(k))
    nonces[k.Identifier], commits[k.Identifier] = r.Nonces, r.Commitments
}
parts := map[string]string{}
for _, k := range group.Shares[:2] {
    parts[k.Identifier] = must(signer.ThresholdSignShare(msg, k, nonces[k.Identifier], commits))
}
sig := must(signer.ThresholdAggregate(msg, commits, parts, group.GroupPublicKey))
pub := must(base64.StdEncoding.DecodeString(group.GroupPublicKey.VerifyingKey))
fmt.Println(ed25519.Verify(pub, msg, sig))
```

### DIDs and the organization behind an agent

(new in sidecar 1.0.0: `NewAgentIdentity`)

`did.jsonl` is the history file of a did:webvh identity, and `WEBVH_DID` holds its DID.

```go
// import: crypto/ed25519, fmt, os, time, signer, sign (github.com/cloudflare/circl/sign)
// did:key: a public key as a DID, and back
pub, _, _ := ed25519.GenerateKey(nil)
did := must(signer.DIDKeyFromEd25519(pub))
fmt.Println(signer.IsDIDKey(did), must(signer.Ed25519FromDIDKey(did)).Equal(pub))

// A public key as one short text
text := must(signer.EncodeEd25519Public(pub))
alg, raw, err := signer.MultikeyDecode(text)
check(err)
fmt.Println(alg, len(raw))

// Check the full history of a did:webvh identity
history := must(os.ReadFile("did.jsonl"))
res := must(signer.VerifyDIDWebVHLog(os.Getenv("WEBVH_DID"), history, time.Now(), signer.DIDWebVHOptions{}))
fmt.Println(res.Metadata.VersionID)

// Follow an agent back to the organization behind it
org := must(signer.NewAgentIdentity(""))
issuer := must(signer.NewAgentIdentity(""))
agent := must(signer.NewAgentIdentity(""))
recognized := must(signer.BuildRecognizedIssuer(org.Signer(), signer.RecognizedIssuerOptions{
    IssuerDID: issuer.DID(), RecognizedActions: []string{signer.ActionIssueAgentIdentity}, ValidSeconds: 3600}))
who := must(signer.BuildAgentIdentityCredential(issuer.Signer(), signer.BuildAgentIdentityCredentialOptions{
    SubjectDID: agent.DID(), Attributes: map[string]any{"name": "billing bot"}, ValidSeconds: 3600}))
// Each credential carries an Ed25519 and an ML-DSA proof: pin the ML-DSA keys.
pinned := map[string]sign.PublicKey{org.DID(): org.Signer().PublicKeyMLDSA(), issuer.DID(): issuer.Signer().PublicKeyMLDSA()}
chain := signer.VerifyIdentityChain(signer.VerifyIdentityChainOptions{
    IdentityCredential: who, RecognizedIssuerCredential: recognized, TrustedRoot: org.DID(),
    RequiredAction: signer.ActionIssueAgentIdentity, MLDSAKeys: pinned})
fmt.Println(chain.Ok, chain.Reason, chain.RootDID == org.DID())
```

### Post-quantum, canonical JSON and time

(new in sidecar 1.0.0: `LoadAgentIdentity` and `SignPostQuantum`)

`mldsa44` is `github.com/cloudflare/circl/sign/mldsa/mldsa44`. This block opens the identity saved on this computer.

```go
// import: crypto/ed25519, fmt, signer, mldsa44
// Ed25519 and ML-DSA-44 proofs side by side
s := must(signer.LoadAgentIdentity(signer.Config{UseSaved: true})).Signer()
cred := must(s.SignPostQuantum(signer.SignOptions{Action: "read", Target: "files", Resource: "a"}))
fmt.Println(signer.ProofSuites(cred))
fmt.Println(must(signer.VerifyProof(cred, s.PublicKeyEd25519(), s.PublicKeyMLDSA())))

// The same on any JSON document, with keys you hold
edPub, edKey, _ := ed25519.GenerateKey(nil)
mlPub, mlKey, _ := mldsa44.GenerateKey(nil)
doc := must(signer.SignDual(map[string]any{"issuer": "did:web:example.com"}, signer.BuildProofSetOptions{
    Ed25519PrivateKey: edKey, MLDSA44PrivateKey: mlKey,
    Ed25519VerificationMethod: "did:web:example.com#key-1", MLDSA44VerificationMethod: "did:web:example.com#key-2"}))
fmt.Println(must(signer.VerifyDualProof(doc, edPub, mlPub)))

// SLH-DSA-SHA2-128s, a second post-quantum kind
slhPub, slhKey, err := signer.GenerateSLHDSA128KeyPair()
check(err)
sig := must(signer.SLHDSA128Sign(slhKey, []byte("hello")))
fmt.Println(signer.SLHDSA128Verify(slhPub, []byte("hello"), sig), len(sig))

// JSON written one fixed way, so every language signs the same bytes
fmt.Println(must(signer.CanonicalizeString(map[string]any{"b": 2, "a": 1})))

// A time, read the one way every language reads it
fmt.Println(must(signer.ParseProtocolTime("2026-01-02T03:04:05Z")).Unix())
```

### Robotics

(new in sidecar 1.0.0: `NewAgentIdentity` and `CheckSignedPhysicalAction`)

A robot credential carries two proofs by default: the Ed25519 one and an ML-DSA (post-quantum) one beside it. So the signer needs its ML-DSA key, which `NewAgentIdentity` makes. A check needs both proofs too, so it needs the issuer's ML-DSA public key: `BothKeysFor` names both keys of one DID.

To sign with the Ed25519 key alone, set `PostQuantum: signer.Bool(false)` in a builder's options (a builder that takes its inputs one by one takes `robotics.Signing{PostQuantum: signer.Bool(false)}` last). To let a check take such a credential, set `RequirePostQuantum: signer.Bool(false)` in its `Keys`. A known ML-DSA key in `MLDSAKeys` always needs its proof.

A record that names another record's proof (a wear reading's `PrevProof`, a consent token reference, a handover acknowledgement) uses `robotics.ProofReference(record)`.

```go
// import: crypto/rand, fmt, time, signer, robotics
robot := must(signer.NewAgentIdentity(""))
seed := make([]byte, 32)
rand.Read(seed)
chip := must(robotics.NewSoftwareRoot(seed, "software")) // a real robot uses its hardware chip
// Both public keys of an identity, for the checks below
keysOf := func(a *signer.AgentIdentity) robotics.Keys {
    return robotics.BothKeysFor(a.DID(), a.PublicKey(), a.Signer().PublicKeyMLDSA())
}

// Identity
id := must(robotics.MintRobotIdentity(robot.Signer(), chip, robotics.MintOptions{
    Make: "Acme", Model: "Arm-7", Serial: "A1", ValidSeconds: 3600}))
ok, _ := robotics.VerifyRobotIdentity(id, keysOf(robot),
    robotics.VerifyRobotIdentityOptions{HardwareRootKey: chip.PublicKeyRaw()})
fmt.Println(ok)

// Physical limits
maxSpeed := 1.0
limits := must(robotics.BuildPhysicalScopeCredential(robot.Signer(), robotics.BuildPhysicalScopeOptions{
    SubjectDID: robot.DID(), MaxSpeedMps: &maxSpeed, AllowedZones: []string{"bay-1"}, ValidSeconds: 3600}))
fast := 2.0
res := robotics.CheckSignedPhysicalAction(limits, robotics.PhysicalAction{SpeedMps: &fast, Zone: "bay-1"},
    keysOf(robot), robot.DID(), time.Now())
fmt.Println(res.OK, res.Reasons)

// Black box: an encrypted log that shows tampering
box := must(robotics.NewBlackBoxLog(seed, ""))
must(box.Append("start", map[string]any{"mode": "auto"}, time.Now().UTC().Format(time.RFC3339)))
fmt.Println(robotics.VerifyBlackboxChain(box.Entries(), "").OK)

// Handshake between two robots
peer := must(signer.NewAgentIdentity(""))
trust := robotics.NewTrustPolicy(nil, true)
hello := must(robotics.BuildHello(robot.Signer(), robotics.BuildHelloOptions{ProposedScope: []string{"lift"}}))
accept := must(robotics.BuildAccept(peer.Signer(), robotics.BuildAcceptOptions{
    Hello: hello, HelloKeys: keysOf(robot), Policy: trust, OfferedScope: []string{"lift"}}))
ok, session := robotics.VerifyAccept(accept, keysOf(peer),
    robotics.VerifyAcceptOptions{Hello: hello, Policy: trust})
fmt.Println(ok, session != nil && session.IsCurrent(time.Now()))
```

### Gemini Robotics tool calls (new in sidecar 1.0.0)

A guard checks each robot tool call that Gemini Robotics-ER 2 asks for before the tool runs: it must fit the robot's signed grant, work area and limits. A refused call never reaches the hardware, and the model gets the reason in plain words.

Every grant, signed call, approval and hand-over carries two proofs, Ed25519 and ML-DSA-44, and both must hold.

```go
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/robotics"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func main() {
	// Fresh keys, for trying it out.
	operatorPub, operatorKey, _ := ed25519.GenerateKey(nil)
	_, robotKey, _ := ed25519.GenerateKey(nil)
	operatorMLDSAPub, operatorMLDSA, _ := signer.GenerateMLDSAKey(signer.AlgorithmMLDSA44)
	_, robotMLDSA, _ := signer.GenerateMLDSAKey(signer.AlgorithmMLDSA44)
	operatorRaw, _ := operatorMLDSAPub.MarshalBinary()
	operatorMultikey, _ := signer.EncodeMLDSAPublic(operatorRaw)
	operatorDID, robotDID := "did:web:operator.example", "did:web:robot.example"

	// The operator signs what this robot may do, once.
	grant, err := robotics.IssueRobotGrant(operatorDID, operatorKey, robotics.RobotGrantOptions{
		Robot:    robotDID,
		Tools:    []string{"move_arm"},
		Area:     map[string]any{"type": "box", "minM": []any{0, 0, 0}, "maxM": []any{1, 1, 1}},
		Limits:   map[string]any{"maxForceN": 20, "maxSpeedMps": 0.5},
		Valid:    time.Hour,
		MLDSAKey: operatorMLDSA,
	})
	if err != nil {
		panic(err)
	}

	moveArm := robotics.RobotTool{
		Spec: map[string]any{
			"name":       "move_arm",
			"parameters": map[string]any{"x": "number", "y": "number", "z": "number", "speed_mps": "number"},
			"robotTool":  map[string]any{"force": 0},
		},
		Run: func(call robotics.RobotCall) (any, error) { return "moved", nil },
	}

	nobodyNear := false
	tools, err := robotics.GuardRobotTools([]robotics.RobotTool{moveArm}, robotDID, robotKey, grant,
		// The operator's pin: both public keys.
		map[string]any{operatorDID: map[string]any{
			"ed25519": base64.RawURLEncoding.EncodeToString(operatorPub),
			"mldsa":   operatorMultikey,
		}},
		robotics.RobotToolsOptions{
			MLDSAKey:   robotMLDSA,
			NearHumans: func() (*bool, error) { return &nobodyNear, nil },
			// The record sink: each decision line, before the tool runs.
			OnRecord: func(line string) error { fmt.Println(line); return nil },
		})
	if err != nil {
		panic(err)
	}
	defer tools.Close()

	fmt.Println(tools.Call("move_arm", map[string]any{"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}, ""))
	// map[output:moved]
}
```

- The record sink is `OnRecord`. It gets each decision line before the tool runs. If it fails, the call is refused.
- `Declarations()` gives the Gemini function declarations to hand to the model. A Go map has no order, so set `ParameterOrder` on a `RobotTool` to keep its required arguments in the order the tool takes them (name order otherwise).
- Each trusted key (`trust`, `Approvers`, `StopAuthorities`, `Peers`) is a pin with both public keys: `{"ed25519": key, "mldsa": ML-DSA Multikey}`.
- `PostQuantum: signer.Bool(false)` is the opt-out, and it is logged. The robot then signs with Ed25519 alone, and a signer pinned by its Ed25519 key alone is accepted. A pinned ML-DSA key still needs its proof.
- An emergency stop counts with its Ed25519 proof alone.
- `RobotPeerMessage` takes the sender's ML-DSA key, and `IssueRobotGrant` takes the operator's in `RobotGrantOptions.MLDSAKey`.
- `Close()` wipes the guard's copy of the robot's seed and ML-DSA key. Calls after that fail.
- Give `CheckMotorCommand` the robot's pin in `MotorCommand.RobotKey`. A did:web robot needs it, and so does a did:key robot unless `PostQuantum` is false.

The full guide, with approvals, stops, image points and hand-off tools, is [Gemini Robotics-ER 2 with Vouch Protocol](https://github.com/vouch-protocol/vouch/blob/main/docs/integrations/gemini-robotics.md).

### Media and transport

(new in sidecar 1.0.0: the `media` and `transport` packages)

The type goes outside the function.

```go
// import: context, encoding/base64, fmt, signer, media, transport
// demoRoute is one way to reach a peer. Yours would send over the network.
type demoRoute struct{}

func (demoRoute) Name() string                                      { return "http" }
func (demoRoute) CanRoute(context.Context, string) bool             { return true }
func (demoRoute) Resolve(context.Context, string) (string, error)   { return "here", nil }
func (demoRoute) Send(context.Context, string, string) (any, error) { return nil, nil }

// Sign a picture or a sound file, and check who made it
key := must(signer.GenerateIdentity("")) // a new did:key and its seed
file := []byte("picture bytes")
mlPub, mlKey, _ := signer.GenerateMLDSAKey("") // the record carries two signatures
mlRaw, mlSecret := must(mlPub.MarshalBinary()), must(mlKey.MarshalBinary())
signed := must(media.SignImageNative(file, key.Seed, media.Members{"did": key.DID, "displayName": "Ana",
    "mldsaSecretKey": base64.StdEncoding.EncodeToString(mlSecret),
    "mldsaPublicKey": base64.StdEncoding.EncodeToString(mlRaw)}))
got := must(media.VerifyImageNative(file, signed["record"].(string),
    media.Members{"mldsaPublicKey": must(signer.EncodeMLDSAPublic(mlRaw))}, media.Host{}))
fmt.Println(got["valid"])

// Send a message to an agent by its DID, whatever the route
env := must(transport.BuildEnvelope(transport.Members{
    "from": "did:web:a.example", "to": "did:web:b.example", "payload": `{"note":"hi"}`}))
manager := must(transport.NewTransportManager(demoRoute{}))
sent := must(manager.Dispatch(context.Background(), env["wire"].(string)))
fmt.Println(sent.Transport)
```

### Sidecar client

(new in sidecar 1.0.0: `NewSidecarClient` and `SidecarSignOptions`)

```go
// import: context, fmt, signer
// The sidecar is running (see Run it above)
client := signer.NewSidecarClient() // else VOUCH_SIDECAR_URL, VOUCH_SIDECAR_TOKEN
ctx := context.Background()
fmt.Println(must(client.Health(ctx))["did"])
cred := must(client.Sign(ctx, map[string]any{"action": "transfer", "target": "payments", "resource": "invoice/42"},
    signer.SidecarSignOptions{ValidSeconds: 120}))
fmt.Println(cred.(map[string]any)["issuer"])
```

### Telemetry

(new in sidecar 1.0.0: `EnableTelemetry`, `DisableTelemetry` and `TelemetrySpan`)

The types go outside the function.

```go
// import: fmt, signer
type printTracer struct{}
type printSpan struct{}

func (printTracer) StartSpan(name string) signer.TelemetrySpan {
    fmt.Println("span", name)
    return printSpan{}
}
func (printSpan) SetAttribute(key, value string)     {}
func (printSpan) AddEvent(string, map[string]string) {}
func (printSpan) End()                               {}

// Any tracer with StartSpan works, such as a small wrapper over OpenTelemetry
check(signer.EnableTelemetry(printTracer{}))
defer signer.DisableTelemetry()
agent := must(signer.NewAgentIdentity(""))
must(agent.Sign(signer.SignOptions{Action: "read", Target: "files", Resource: "a"}))
```

### Job cards

One signed card for a whole job. It says what your agent, and every helper it makes, may do freely, only so many times, or only after asking you. The guard counts every call in one place, so the whole family shares one set of limits.

```go
store := must(signer.NewMemoryJobStore("")) // or signer.OpenFileJobStore(id, "", true), shared on this computer
line := must(agent.AgentLine()) // names the agent's two keys
card := must(owner.JobCard("Look up 20 customers and email asha@acme.com", signer.JobCardOptions{
	To: line, Tools: []signer.JobTool{{Name: "crm_lookup", Arguments: []string{"customer_id"}}},
	Target: "acme-dev", Store: store,
	Approve: func(screen string, _ map[string]any) bool { fmt.Println(screen); return true },
}))
guard := must(p.Guard(signer.WithGuardJobStore(store))) // p: your loaded policy
```

The agent signs each call under the card, for the resource `signer.JobCallResource(cardID, arguments)`. `agent.Call` on an MCP session does this for you when you pass the card as the parent grant. A call that needs your yes waits as a request: sign it with `owner.SignJobApproval(card, request, 0)` and hand it to `store.Approve`. `owner.SignJobStop(card)` signs a stop of that card, for `store.Stop`. With no `Store`, `JobCard` counts in a new folder under `~/.vouch/jobs` and keeps the card there, and a guard with no job store counts in the folder the card names. Without that folder, every call under the card is refused.

Guards on several servers count one card at the vitals service it names (`vouch vitals --counter`). Give each guard the counter there:

```go
store := must(signer.NewVitalsJobStore("http://127.0.0.1:8088", signer.VitalsJobStoreOptions{
	Vitals: vitalsDID, StoreID: storeID, // storeID: the card's countedAt.store, or the vitals DID
	MLDSAKey: vitalsMLDSAKey, // the "u..." key vouch vitals prints when it starts
}))
guard := must(p.Guard(signer.WithGuardJobStore(store)))
```

The guard sends each signed call to the vitals service, which checks it again, counts it and signs its answer with both of its keys. `MLDSAKey` checks the second signature (new in 5.1.0). The guard finds it by itself when the policy pins the service's `mldsa` key in `trust.keys`, or when the card names it in `countedAt.vitalsKeys` and the policy pins both keys of the card's owner. Without it, the answer is not taken (`mldsa_key_missing`), and `RequirePostQuantum: signer.Bool(false)` reads a service on an older version. A call under a card counted at a vitals service brings its job pass and a session proof, each with two signatures, and the guard checks both. A guard with an identity signs its reports of refused calls with both keys, as the policy's `signing.hybrid` says. The guard believes only that service's answer to that very call, and asks once more, right before it allows the call, whether the job was stopped. Plain http goes only to this machine; use https for any other. When the counter cannot be reached, every call under the card is refused. A call can use a slot and still be refused, when its answer comes too late or the job was stopped in between, so a limit is never passed.

When the owner's key has an ML-DSA part, as `NewAgentIdentity` makes it, the card, the yes and the stop carry two signatures, Ed25519 and ML-DSA-44. The guard checks both.
Helpers and calls take one line each. A helper is a new identity with a grant for just the tools you name, under the card. It remembers its chain, so its own calls and helpers need no grant passed in:

```go
helper := must(agent.Helper([]string{"crm_lookup"}, signer.HelperOptions{ParentChain: []map[string]any{card}}))
request := must(helper.SignCall("crm_lookup", map[string]any{"customer_id": "C1"}, signer.SignCallOptions{}))
decision := guard.CheckCall(request, signer.CheckCallOptions{LivePass: pass}) // at the tool's server; run the tool with request["arguments"]
```

A helper's grant and its calls carry both signatures, Ed25519 and ML-DSA. A helper gets both keys when it is made, and its grant names them. The job card names the lead's keys when you make it for the text of `agent.AgentLine()`. So a guard has to know one thing: the owner's two keys, in `trust.keys`. A card for a DID alone, or a helper made with 5.0.0, names no second key: when the guard pins the owner with both keys, it checks that agent's Ed25519 signature, and the log and the answer (`OneSignature`) name the agent. When the owner is not pinned this way, the guard refuses the call. To take one signature for every call, set `requirePostQuantum` to false in the policy's `credential`, make the card for the DID alone, and set `PostQuantum: signer.Bool(false)` in `HelperOptions` and `SignCallOptions`. When a call fails because the policy pins no ML-DSA key for a did:key it trusts, the guard's log line says so and shows the `trust.keys` entry to add. The caller is told no more than before.

The lead keeps the card it was given once, so its next `Helper` or `SignCall` needs no `ParentChain`. `CheckCall` works out the resource from the arguments that came, so changed arguments are refused. Pass what else came with the call, such as the live pass, in `CheckCallOptions`. `IssueReplica` gives back the replica and the chain it works under, root first: the replica grant alone, or under a card the whole chain with the replica grant last. The replica remembers that chain. Under a card it may make helpers, never another replica.

### A helper with wrapped tools (new in 5.1.0)

Wrap your own functions once with `SignTools`, and give it the helper. Each call is signed under the card the helper holds, and says exactly which arguments it is for:

```go
tools := must(signer.SignTools(helper, map[string]signer.ToolFunc{
	"crm_lookup": func(ctx context.Context, arguments, credential map[string]any) (any, error) {
		return lookUp(arguments["customer_id"]) // your function
	},
}, signer.SignToolsOptions{Guard: guard}))
customer, err := tools["crm_lookup"](ctx, map[string]any{"customer_id": "C1"})
```

`helper.Call(ctx, session, "crm_lookup", arguments)` does the same for a tool on a guarded MCP server.

A call the card does not allow, or outside the helper's own grant, is not signed and does not run. Each call carries both signatures, Ed25519 and ML-DSA. A helper's do too: its grant names its ML-DSA key. `PostQuantum: signer.Bool(false)` signs with Ed25519 alone. A grant you pass in (`ParentChain`) is used first, then the one the helper holds, then the one `VOUCH_GRANT` names. With `Guard`, the guard checks and counts each call before the function runs. Leave it out when the tool's server has a guard of its own, or the call is counted twice. A tool with a guard inside another one with a guard: the same guard checks and counts the call once, and two different guards both check it, so the tool runs only when both say yes. Guards that share a job store count the call once, and guards with a store each count it in each.

A card counted at a vitals service (`countedAt.vitals`) needs a live session. Start it at that service, and each MCP call under the card sends its job pass and session proof by itself, and so does a wrapped tool with a `Guard`: `helper.StartHeartbeatsAt("http://127.0.0.1:8088", signer.HeartbeatsAtOptions{})`. `JobPass` and `SessionProof` give the two for a call you send yourself. New in 5.1.0.

The tool runs with exactly the arguments that were signed. When a server lists what a tool takes, a call with an argument the tool does not take is refused. When the card's line goes by an argument, a tool that takes any argument gets only the ones it lists. One that lists none gets the ones that line names. A function you give a `Guard` here is such a tool. A lead keeps the job card it made a helper under, and signs everything under it. A call outside the card does not run. To sign an ordinary call, load the lead again and use that one: it holds no card. A replica's tools sign under the replica's grant, and a call outside that grant does not run. Handing on a part of the card (`Delegate`) gives back the whole chain, for the other agent to sign with. When a call the guard counted then fails, the error or the log says that it still counts.

### More examples

[`go-sidecar/examples`](examples) holds runnable programs: credential verification, a robotics evidence pack and a robotics accountability loop.

## Test

```bash
bash build-native.sh
go vet ./...
go test ./...
```

The Python and TypeScript tests that start the real sidecar build it first and set `VOUCH_SIDECAR_BIN`.

## Budgets, pacing, reputation and task limits

New in sidecar 1.0.0. Give an agent a spending budget, keep its total across a restart, hold a training run to an agreed pace, score an agent from signed receipts, and limit each tool call of a task. The names match Python's, and so do the refusal words.

Start with `signer.NewBudgetVerifier`, `signer.NewFileLimitStore`, `signer.NewPaceKeeper`, `signer.NewReputationEngine`, `signer.CompileTask`, `signer.NewTaskGrantGuard`, `signer.NewIssuingEpochs`. The guide is at https://vouch-protocol.org/help/#limits-every-language

`signer.NewFileLimitStore` keeps totals over a restart on Linux, macOS and Windows. The file and its folder have to be yours alone. On Windows the store reads who owns them and who may change them, and it makes a new file for your user only. If other users could change them, it refuses and shows the command that fixes it.

Also new in sidecar 1.0.0: a signed list of an operator's devices. Start with `signer.EnrollCensusDevice` and `signer.BuildCensus`.

Also new in sidecar 1.0.0: the rest of the pacing checks, from proven ordering to proof of restraint. Start with `signer.ProvePosition`, `signer.CheckPipelineStep`, `signer.CheckAdvancement`, `signer.RegisterConcern`, `signer.DecideStepAdmission`, `signer.CheckRedlineOrdering`, `signer.CollectDisclosureRound`, `signer.AuthorizeOversightStep`, `signer.AdmitWorkload`, `signer.AttestRestraint`.
