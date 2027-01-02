# Go Sidecar Reference

The Go sidecar is a long-running program that holds the private signing keys in its own process, away from the AI model. Use it when a model drives your agent, or when apps in several languages need one signing service. Other languages call it over HTTP.

Under the hood, the sidecar and the Go `signer` package run the protocol's rules on the Rust core. That's the same code every other Vouch Protocol SDK uses, linked in through cgo.

- The core does verifying, signing, delegation and grant chains, attenuation (narrowing) and authority state.
- The Go code holds the keys, the stores, the fetching and the HTTP server.

The HTTP API is the same as before.

## Install

You have three choices.

**1. Download the binary** for your platform from a `sidecar-v*` release at https://github.com/vouch-protocol/vouch/releases. The files are `vouch-sidecar-linux-amd64`, `vouch-sidecar-linux-arm64`, `vouch-sidecar-darwin-amd64`, `vouch-sidecar-darwin-arm64` and `vouch-sidecar-windows-amd64.exe`. Check it against the release's `SHA256SUMS`:

```bash
sha256sum --check --ignore-missing SHA256SUMS
chmod +x vouch-sidecar-linux-amd64
```

**2. Run the container image**, `ghcr.io/vouch-protocol/sidecar`.

**3. Build from source.** The sidecar runs its rules on the Rust core, linked in through cgo, so this needs Rust, Go and a C compiler:

```bash
git clone https://github.com/vouch-protocol/vouch
cd vouch/go-sidecar
bash build-native.sh
go build ./cmd/vouch-sidecar
```

`go install ...@latest` can't build it, because the module download has no Rust core to link. A `go build` before `bash build-native.sh` stops with an error that says to run it.

## Run

The sidecar needs a policy file and won't start without one. `vouch policy init --signer --action transfer` writes one that lets this machine's own DID sign `transfer` and nothing else. `vouch policy check` lists the problems in one. The sidecar reads JSON only.

**macOS / Linux**

```bash
vouch init -y                                  # an identity in ~/.vouch/keys
vouch policy init --signer --action transfer   # what it may sign
./vouch-sidecar                                # listens on 127.0.0.1:8877
```

**Windows (PowerShell)**

```powershell
vouch init -y
vouch policy init --signer --action transfer
.\vouch-sidecar.exe
```

For a quick try with no saved identity, `VOUCH_KEY=ephemeral` uses a throwaway key for this run:

```bash
VOUCH_KEY=ephemeral ./vouch-sidecar --did did:web:agent.example.com --port 8877
```

Here's a policy that lets the sidecar sign one action. The rule names the sidecar's own DID:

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
| `signing` | `defaultValidity` (5 minutes if unset), `maxValidity` (1 hour if unset, 12 hours at most), `hybrid` (the post-quantum proof set), `consent` (`never`, `first-use`, `always`), `allowAnyAction` |
| `network` | `allowedOrigins` (browser origins that may call it, including `chrome-extension://...` and `moz-extension://...`), `allowedHosts` (the Host names it answers) |

Flags and settings:

| Flag | Setting | Meaning |
|---|---|---|
| `--policy` | `VOUCH_POLICY` | The policy file (else `./vouch-policy.json`) |
| `--key` | `VOUCH_KEY` | Where the key is: a Multikey key file, `kms:aws:<key>`, `kms:gcp:<key version>`, the key itself, or `ephemeral[:<domain>]`. `--key` wins. A passphrase-locked file passed this way is refused: keep it in the keystore. The path may be a link, as in a Kubernetes Secret mount: the sidecar follows it and checks the file it points to |
| `--did` | `VOUCH_DID` | The identity to sign as, when the keystore holds more than one (and with an ephemeral key) |
| `--host` | `VOUCH_SIDECAR_HOST` | Address to listen on (default `127.0.0.1`) |
| `--port` | `VOUCH_SIDECAR_PORT` | Port (default 8877) |
| | `VOUCH_SIDECAR_TOKEN` | The bearer token callers send. Required on any address but loopback |
| | `VOUCH_KEY_PASSPHRASE` | Opens a passphrase-locked identity |
| `--otel-endpoint` | | OpenTelemetry collector address, such as `http://localhost:4318`. Each signing request becomes a trace span |
| `--verbose` | | Log every request |

With no flags at all, `vouch-sidecar` signs as the identity `vouch init` saved, and reads `./vouch-policy.json`. At start it logs which policy file it read and how it found it. It does not read your own `~/.vouch/policy.json` (the one the MCP signer reads) unless you name it; when it finds no policy and that file exists, it says how to use it. To have both read one file, name it with `VOUCH_POLICY`.

Every `POST` needs the header `Content-Type: application/json`. Without it the answer is 415, which keeps a web page's form posts out. The answer's first line is `Content-Type must be application/json`, and the lines after it show a `curl` example with the header.

A few rules about keys and old settings:

- With no key, it doesn't start. It never makes up a lasting one.
- A key setting from before release 4.0 that's still set stops the start. The message names it and says what replaces it.
- The old flags `--allowlist`, `--default-validity`, `--max-validity`, `--hybrid`, `--consent` and `--allow-origin` are now policy settings.
- `vouch keys convert` turns an older key into the one key file format.

If the saved identity is locked with a passphrase, the sidecar opens it with `VOUCH_KEY_PASSPHRASE`, or asks for the passphrase when you run it in a terminal.

When `VOUCH_KEY_PASSPHRASE` is set and the identity file isn't locked, it refuses to start. That way, a locked file swapped for an unlocked one gets noticed.

The caller decides how long each credential lasts by sending `validSeconds`, a whole number of seconds above zero. `signing.defaultValidity` is what a caller gets when it sends none, and `signing.maxValidity` is the ceiling. To change either, edit the policy file and restart the sidecar.

`vouch sidecar` (Python) and `vouch-sidecar-ts` (the TypeScript SDK) are launchers. They find this binary and run it with the flags you give. They look in this order:

1. `VOUCH_SIDECAR_BIN`.
2. `vouch-sidecar` on the PATH.

When `vouch sidecar` finds none, it downloads the release binary for your platform and checks it against `SHA256SUMS` before running it.

## HTTP API

### POST /sign

Sign a credential.

Request:
```json
{
    "intent": {
        "action": "submit_claim",
        "target": "claim:HC-001",
        "resource": "https://insurance.example.com/claims/HC-001"
    },
    "validSeconds": 300,
    "reputationScore": 85,
    "credentialStatus": null,
    "parentCredential": null
}
```

Only `intent` is required.

- `validSeconds` is a whole number above zero. Leave it out for the default.
- For an action that spends, put the amount in the intent: `"amount": 50`. A grant with a spending cap needs it on every action, 0 for one that spends nothing.
- `parentCredential` is a grant, or a grant chain with the root first. The sidecar checks the intent against it with the same rules the SDKs apply when they sign, and builds the delegation links itself. Anything outside the grant is refused with a 403 and the SDK's reason. The `Vouch-Code` header has one fixed word for it, such as `scope_exceeds_parent`.
- A `delegationChain` in the request is a 400. So is any field the sidecar doesn't know, with the field named.

Response (`200 OK`):
```json
{
    "@context": ["https://www.w3.org/ns/credentials/v2", "..."],
    "type": ["VerifiableCredential", "VouchCredential"],
    "issuer": "did:web:agent.example.com",
    "validFrom": "...",
    "validUntil": "...",
    "credentialSubject": {
        "id": "did:web:agent.example.com",
        "intent": {...}
    },
    "proof": {
        "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "verificationMethod": "did:web:agent.example.com#key-1",
        "proofPurpose": "assertionMethod",
        "created": "...",
        "proofValue": "z..."
    }
}
```

By default, since `signing.hybrid` is on, `proof` is an array of two proofs over the same document: one `eddsa-jcs-2022` (`proofValue` in base58btc) and one `mldsa44-jcs-2024` (`proofValue` in base64url-nopad multibase).

The sidecar signs exactly what was sent. So it refuses, with a 400, a request that holds any of these:

- a number beyond plus or minus 9007199254740991 (2^53-1),
- text that isn't valid Unicode,
- objects or lists nested more than 64 levels deep,
- an object that repeats a member name.

The body must be strict JSON. The nesting depth is checked first. After that, the first problem in the body decides the answer.

Rules for the request itself:

- A path must be exactly one of the served paths, so `//sign` gets 404 with no redirect.
- A request sends one Host header and at most one Content-Type, Content-Length and Authorization header.
- It sends its body with a Content-Length header. A body sent with Transfer-Encoding is refused, and so is a body shorter than its Content-Length.
- A Content-Length above the 1 MiB limit gets 413 before anything is read.

`credentialStatus` is signed on `/sign/hybrid` too. When the identity has no saved post-quantum key, the sidecar does not start: run `vouch init --did <did> --add-post-quantum-key`, or set `"signing": {"hybrid": false}` to sign with Ed25519 alone.

### Other endpoints

- `GET /health` - readiness, the DID, the key source, the validity settings, and the time of the last signature
- `GET /did` - return the configured DID and verification method
- `GET /pubkey` - return the Multikey-encoded public keys
- `GET /.well-known/did.json` - the DID document for the signing key
- `POST /sign/hybrid` - explicit post-quantum signing endpoint
- `POST /sign/content` - sign page content for a web page or a browser extension (only with `signing.consent` on)

For browser callers:

- With `network.allowedOrigins` set, a request with any other `Origin` header is a 403 before anything runs.
- Every browser request needs the token. The sidecar makes one in `~/.vouch/sidecar-token` when none is set.
- With `signing.consent` on, the sidecar asks the person before it signs content for a page. `first-use` asks once per caller for credentials and once for grants, and `always` asks every time. Signing page content (`POST /sign/content`) always asks.

## Calling from Python

```python
from vouch.servers.sidecar import SidecarClient

sidecar = SidecarClient()          # http://127.0.0.1:8877, token from VOUCH_SIDECAR_TOKEN
signed_credential = sidecar.sign(
    {"action": "...", "target": "...", "resource": "..."}, valid_seconds=300
)
```

Plain HTTP works too: `POST /sign` with the JSON above.

## Calling from TypeScript

```ts
const resp = await fetch('http://localhost:8877/sign', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
        intent: { action: '...', target: '...', resource: '...' },
        validSeconds: 300,
    }),
});
const signed = await resp.json();
```

Or use the `SidecarClient` from `@vouch-protocol-official/sdk`.

## Why a sidecar?

Three reasons:

1. **Prompt injection can't steal keys.** Even if the model is tricked into leaking its context, the private key is in a separate process, not in the context.
2. **Apps in several languages** can all share one signing service, without each one holding a key.
3. **Key rotation** happens in one place, not N places.

## Deployment patterns

### Docker

The sidecar links the Rust core, so an image is built from the repository root with the Dockerfile in `go-sidecar/`, which builds the core first:

```bash
docker build -f go-sidecar/Dockerfile -t vouch-sidecar .
```

The published image is built the same way. Run it in the folder that holds the policy, so that `vouch revoke` in that folder reaches the sidecar too:

```bash
docker run --rm -p 127.0.0.1:8877:8877 \
  --user "$(id -u):$(id -g)" -e HOME=/home/vouch \
  -e VOUCH_SIDECAR_TOKEN -e VOUCH_POLICY=/policy/vouch-policy.json \
  -v "$HOME/.vouch/keys:/home/vouch/.vouch/keys:ro" \
  -v "$PWD:/policy:ro" \
  ghcr.io/vouch-protocol/sidecar:1.0.0 --host 0.0.0.0
```

Inside a container, the sidecar listens on all addresses so the port mapping can reach it. So it needs `VOUCH_SIDECAR_TOKEN`.

In a Kubernetes pod, where the agent shares localhost with the sidecar, leave `--host` and the token out.

### Kubernetes sidecar container

Run it as a sidecar in the same pod as the app container that runs the model. They share `localhost`, so the model never reaches outside the pod for signing. Mount the private key from a secret.

### KMS-backed

KMS is a cloud key service: the key lives there and signs there.

Set `VOUCH_KEY=kms:aws:...` or `kms:gcp:...` (or pass the same value to `--key`). The sidecar then signs with Ed25519 keys in AWS KMS or Google Cloud KMS.

The private key never leaves the service. Every signature the service returns is checked against the key's public half before it's used.

```bash
vouch-sidecar --key kms:aws:alias/vouch-agent --did did:web:agent.example.com
vouch-sidecar --key kms:gcp:projects/p/locations/global/keyRings/vouch/cryptoKeys/agent/cryptoKeyVersions/1
```

How it behaves:

- It uses the usual AWS credential chain, or Google application default credentials.
- Without `--did`, it signs as a `did:key` of the key's public half. A `--did` that's the did:key of a different key is refused.
- A cloud key needs `"signing": {"hybrid": false}`. A cloud key signs Ed25519 proofs only, so `/sign/hybrid` with a cloud key answers 409. The post-quantum key stays with a saved identity.

AWS setup:

- Keys use key spec `ECC_NIST_EDWARDS25519` with key usage `SIGN_VERIFY`.
- The caller needs `kms:Sign` and `kms:GetPublicKey`.
- The region comes from a key ARN, from `AWS_REGION` or from the AWS config file.
- The sidecar signs with the key ARN the service reports. So moving an alias to another key later can't swap the key it signs with.

Google setup:

- Keys use purpose `ASYMMETRIC_SIGN` with algorithm `EC_SIGN_ED25519`, and name a key version.
- They need `roles/cloudkms.signerVerifier`.

Each call to the key service is bounded at 10 seconds.

Azure Key Vault and Azure Managed HSM don't offer Ed25519 keys, so they can't sign these credentials.

## Go API surface (for direct use)

If you embed the sidecar into another Go service:

```go
import "github.com/vouch-protocol/vouch/go-sidecar/signer"

s, _ := signer.New(signer.Config{
    DID: "did:web:agent.example.com",
    PrivateKeyJWK: "...",
})

cred, err := s.Sign(signer.SignOptions{
    Intent: map[string]any{
        "action":   "submit_claim",
        "target":   "claim:HC-001",
        "resource": "https://insurance.example.com/claims/HC-001",
    },
    ValidSeconds: 300,
})
```

To verify:

- `signer.VerifyWith(credential, opts...)` returns whether it passed, and the passport.
- `signer.VerifyWithReason` also returns why a credential was refused, in the same words every Vouch Protocol SDK uses. `signer.VerifyWithOutcome` gives the same answer with a `Code`, one fixed word such as `nonce_replay`, when a chain of grants is the problem or the credential was already used. `help.CodeFor(reason, detail)` gives the code of a reason you already have.
- With trusted roots named, a credential from an issuer outside them needs a delegation chain back to a root. `signer.WithChainOutsideRoots()` turns that off, for a host that applies its own chain rule.

### Heartbeats and a vitals service

```go
v, err := signer.NewVitals(vitalsIdentity)
hb, err := agent.Heartbeat(v.DID())
livePass, err := v.Check(hb) // a refusal is a *signer.HeartbeatRefused

err = agent.StartHeartbeats(v, time.Minute, nil) // agent.LivePass() stays fresh
agent.StopHeartbeats()
```

The rules run in the Rust core, so a refusal reads the same as in Python. A
vitals service refuses a heartbeat from its own DID or key.
`signer.NewHeartbeatSession` is the step-by-step form, and `signer.CanaryChain`
the chain of secrets that links one heartbeat to the next.

## The policy package and the Go guard

The policy loader is public: `github.com/vouch-protocol/vouch/go-sidecar/policy`.

A loaded policy keeps its trust keys, delegate setting, credential limits (including `requireSuites`), freshness tiers, heartbeat vitals services and the `robotics` limits.

```go
p, err := policy.Load("vouch-policy.json")
if err != nil { log.Fatal(err) }
guard, err := p.Guard()
decision := guard.Check(credential, signer.GuardCall{Action: "read", Resource: "inbox"})
```

`signer.Guard` decides a call with the same steps and refusal words as the Python and TypeScript guards. `signer.VerifyLivePass` and `signer.EvaluateTrust` check a LivePass on the Rust core.

The guard can read an agent's DID document. Give it a function that gets JSON from a URL, and it works out the URL from the agent's `did:web`. The function should use HTTPS only, follow no redirects, reach public addresses only, set a time limit and a size limit, and refuse a document that names a member twice (read the body, call `signer.CheckNoDuplicateKeys(body)`, then `json.Unmarshal`):

```go
guard, err := p.Guard(
	signer.WithGuardDIDDocumentFetcher(getJSON), // the DID documents of agents
	signer.WithGuardStatusFetcher(getJSON),      // the lists of revoked credentials
)
```

- The agent's keys come from its document. When a post-quantum key is listed there for signing, the guard asks for that signature too, on the call and on every grant above it.
- A pinned agent's document is read as well, for the same reason. If it cannot be fetched, the pinned keys decide.
- An agent is refused when the document at its address is not its own: one with another `id`, or with none. That holds for a pinned agent too.
- The guard asks your function only for agents the policy accepts, only for addresses on a host in `network.fetchHosts`, and never with `network.didResolution` off. It stops asking once the time in `network.fetchBudget` is spent.
- Your function decides how long a fetched document is kept. Keep it for at most 300 seconds, as the other guards do.
- `WithGuardDIDLogFetcher` does the same for `did:webvh`.
- `VerifyWith` has both options too: `WithDIDDocumentFetcher` and `WithDIDLogFetcher`.
- `WithGuardKeyResolver` gives the guard one key, so the guard checks one signature with it. With both, the document alone decides for a `did:web` agent. The key resolver is not asked for that agent, also when its document cannot be fetched or `network.didResolution` is off.

A verifier given no key source accepts a did:key issuer only once it's named (`WithPublicKey`, `WithKeyResolver`, `WithTrustedRootKeys` or `WithTrustedRoot`). Otherwise `VerifyWithReason` answers with `ReasonUnpinnedDidKey`. `WithoutPinnedDidKey()` is for a host that decides issuer trust itself.

The sidecar's `-s` / `--sensitive` flag stops the start with "sensitive mode is not available in this release".

## SPIFFE bridge and traces

SPIFFE gives each running workload its own identity. The `spiffe` package (`github.com/vouch-protocol/vouch/go-sidecar/spiffe`, built on go-spiffe) ties an agent's DID to the SPIFFE ID of the workload it runs as. It uses the same binding credential and reason codes as Python:

```go
facts, err := spiffe.FetchX509(ctx, "", time.Now())
binding, err := spiffe.IssueBinding(did, signer.SignerVerificationMethod(did), key, facts, spiffe.IssueOptions{})

check, err := spiffe.NewBindings(bindings, spiffe.BindingsOptions{TrustDomains: []string{"example.org"}})
guard, err := policy.Guard(signer.WithGuardPeerCheck(check))
peer, err := spiffe.PeerID(tlsConn.ConnectionState(), nil, time.Now())
decision := guard.Check(credential, signer.GuardCall{Action: "read", Resource: r, PeerSpiffeID: peer})
```

A call whose mTLS peer isn't the workload the agent bound itself to is refused with `untrusted issuer` and a fixed detail.

`spiffe.LoadBindings("bindings.json", spiffe.BindingsOptions{})` takes the file that `vouch bind` writes, and reads it again at every call.

For an HTTP server:

- `spiffe.NewPeerReader(spiffe.PeerOptions{TrustDomains, Bundles})` builds a reader. It refuses to build without a bundle for every trust domain.
- `reader.PeerFromRequest(r)` has the Vouch Protocol core check the certificates the client presented (`r.TLS.PeerCertificates`) against the bundle of the leaf's own trust domain. So it works with go-spiffe's `tlsconfig.MTLSServerConfig` as well as `crypto/tls` client verification.
- `reader.CallFromRequest(r, call)` puts the peer on a `GuardCall`, replacing any value already there. The guard needs `signer.WithGuardPeerCheck(bindings)`: without it, a call read this way is refused with `this server does not check which workspace a call comes from`.
- A header, two SPIFFE URI SANs, a CA leaf, a certificate from another domain's CA or a trust domain outside the list gives no peer.
- Certificates may use ECDSA P-256 or P-384 with SHA-256 or SHA-384, RSA (PKCS #1 v1.5 or PSS) of 2048 to 16384 bits with SHA-256, SHA-384 or SHA-512, or ML-DSA-44, -65 or -87; anything else, such as Ed25519, P-521 or SHA-1, is refused with `svid_untrusted` and a detail that names it. The Vouch Protocol core checks the chain, the same as in every SDK.
- `signer.WithGuardAuthority(source)` (new in sidecar 1.0.0) gives the guard your answer to "does the authority behind this call still stand?", which a tier that checks the authority epoch or asks for a live co-sign needs. An `*signer.AuthorityEpochs` can be that answer as it is.

The shared vectors are `test-vectors/spiffe/binding.json` and `test-vectors/spiffe/svid-chains.json`.

With `--otel-endpoint`, the sidecar's span for each signing request carries `vouch.operation` (`sign`) and `vouch.decision` (`allow` or `refuse`). These are the same attribute names as the Python and TypeScript SDKs.

A refused request's span shows the action as `<action>` and `vouch.refusal.reason` in fixed words. A signing that failed in the sidecar (status 500 or above) also carries `error.type`, the status code. The `refused` log line shows the action as a short digest. The Go guard's log line for a refused call shows a digest of the issuer, the action and the resource, as Python and TypeScript do. An issuer your policy names is shown as written.

## Modules quick-map

| Package | Purpose |
|---|---|
| `signer` | Credential issuance and verification (Ed25519 and the post-quantum proof set) |
| `signer.NewStatusList`, etc. | BitstringStatusList primitives |
| `cmd/vouch-sidecar` | HTTP daemon entrypoint |
| `spiffe` | The SPIFFE bridge: SVID checks, bindings, `PeerID`, `NewPeerReader`, a guard peer check |
| `internal/core` | The cgo bridge to the Rust core |
