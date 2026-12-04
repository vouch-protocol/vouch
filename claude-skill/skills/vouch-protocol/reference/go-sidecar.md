# Go Sidecar Reference

Long-running daemon that holds private signing keys in its own process,
isolating them from the LLM. Other languages call it over HTTP.

## Install

```bash
go install github.com/vouch-protocol/vouch/go-sidecar/cmd/vouch-sidecar@latest
```

Or build from source:

```bash
git clone https://github.com/vouch-protocol/vouch
cd vouch/go-sidecar
go build ./cmd/vouch-sidecar
```

## Run

The sidecar needs a policy file and does not start without one. `vouch policy
init` writes a starter, and `vouch policy check` lists the problems in one.

**macOS / Linux**

```bash
vouch init -y                                  # an identity in ~/.vouch/keys
vouch policy init                              # then add rules for the DID `vouch whoami` prints
./vouch-sidecar --policy vouch-policy.json     # listens on 127.0.0.1:8877
```

**Windows (PowerShell)**

```powershell
vouch init -y
vouch policy init
.\vouch-sidecar.exe --policy vouch-policy.json
```

For a quick try with no saved identity, `--dev` uses a throwaway key for this run:

```bash
./vouch-sidecar --did did:web:agent.example.com --port 8877 --dev
```

A policy that lets the sidecar sign one action (the rule names the sidecar's own
DID):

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

The sidecar refuses to start when the rules have nothing for its own DID, unless
the policy sets `signing.allowAnyAction`.

| Policy section | What the sidecar reads from it |
|---|---|
| `rules` | What it may sign for its own DID. `checks.requireResource` refuses a credential with no resource |
| `signing` | `defaultValidity` (5 minutes if unset), `maxValidity` (1 hour if unset, 12 hours at most), `hybrid` (the post-quantum proof set), `consent` (`never`, `first-use`, `always`), `allowAnyAction` |
| `network` | `allowedOrigins` (browser origins that may call it, including `chrome-extension://...` and `moz-extension://...`), `allowedHosts` (the Host names it answers) |

Flags and settings:

| Flag | Setting | Meaning |
|---|---|---|
| `--policy` | `VOUCH_POLICY` | The policy file (else `./vouch-policy.json`) |
| `--key` | `VOUCH_KEY` | Where the key is: a Multikey key file, `keyring:<did>`, `kms:aws:<key>`, `kms:gcp:<key version>`, the key itself, or `ephemeral[:<domain>]`. `--key` wins. A passphrase-locked file passed this way is refused: keep it in the keystore. The path may be a link, as in a Kubernetes Secret mount: the sidecar follows it and checks the file it points to |
| `--did` | `VOUCH_DID` | The identity to sign as, when the keystore holds more than one (and with `--dev`) |
| `--host` | `VOUCH_SIDECAR_HOST` | Address to listen on (default `127.0.0.1`) |
| `--port` | `VOUCH_SIDECAR_PORT` | Port (default 8877) |
| | `VOUCH_SIDECAR_TOKEN` | The bearer token callers send. Required on any address but loopback |
| | `VOUCH_KEY_PASSPHRASE` | Opens a passphrase-locked identity |
| `--kms`, `--dev` | | Shorthands for `--key kms:...` and `--key ephemeral`. `--kms` cannot be combined with `--key`, `--dev`, `signing.hybrid` or `-s/--sensitive` |
| `--sensitive` / `-s` | | Wrap responses in JWE so credentials are encrypted in flight |
| `--otel-endpoint` | | OpenTelemetry collector address, such as `http://localhost:4318`. Each signing request becomes a trace span |
| `--verbose` | | Log every request |

With no flags at all, `vouch-sidecar` signs as the identity `vouch init` saved
(and reads `./vouch-policy.json`). With no key it does not start, and it never
makes up a lasting one. A key setting from before release 4.0 that is still set
stops the start, by name, with what replaces it. The old flags `--allowlist`,
`--default-validity`, `--max-validity`, `--hybrid`, `--consent` and
`--allow-origin` are now policy settings. `vouch keys convert` turns an older
key into the one key file format.

If the saved identity is locked with a passphrase, the sidecar opens it with
`VOUCH_KEY_PASSPHRASE`, or asks for the passphrase when you run it in a
terminal. When `VOUCH_KEY_PASSPHRASE` is set and the identity file is not
locked, it refuses to start, so a locked file swapped for an unlocked one is
noticed.

The caller decides how long each credential lasts by sending `validSeconds`, a
whole number of seconds above zero. `signing.defaultValidity` is what a caller
gets when it sends none, and `signing.maxValidity` is the ceiling. Change either
by editing the policy file and restarting the sidecar.

`vouch sidecar` (Python) and `vouch-sidecar-ts` (the TypeScript SDK) are
launchers: they find this binary, looking at `VOUCH_SIDECAR_BIN` first, then
`vouch-sidecar` on the PATH, then where `go install` puts it, and run it with the
flags you give.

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

Only `intent` is required. `validSeconds` is a whole number above zero (leave it
out for the default). `parentCredential` is a grant, or a grant chain with the
root first: the sidecar checks the intent against it with the same rules the SDKs
apply when they sign, builds the delegation links itself, and refuses anything
outside the grant with a 403 and the SDK's reason. A `delegationChain` in the
request is a 400, and so is any field the sidecar does not know, with the field
named.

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
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "verificationMethod": "did:web:agent.example.com#key-1",
        "proofPurpose": "assertionMethod",
        "created": "...",
        "proofValue": "z..."
    }
}
```

With `signing.hybrid` set (or on `/sign/hybrid`), `proof` is an array of two proofs, one `eddsa-jcs-2022`
(`proofValue` in base58btc) and one `mldsa44-jcs-2024` (`proofValue` in
base64url-nopad multibase), over the same document.

The sidecar refuses, with a 400 answer, a request that holds a
number beyond plus or minus 9007199254740991 (2^53-1), text that is not valid
Unicode, objects or lists nested more than 64 levels deep, or an object that
repeats a member name, so it signs exactly what was sent. The body
must be strict JSON. The nesting depth is checked first, and after that the
first problem in the body decides the answer.

A path must be exactly one of the served paths, so `//sign` gets 404 with no
redirect. A request sends one Host header and at most one Content-Type,
Content-Length and Authorization header, and sends its body with a
Content-Length header. A body sent with Transfer-Encoding is refused, and so
is a body shorter than its Content-Length. A Content-Length above the 1 MiB
limit gets 413 before anything is read.

`credentialStatus` is signed on `/sign/hybrid` too. When the identity has no
saved post-quantum key, `/sign/hybrid` answers 409 with the advice to run
`vouch init --did <did> --add-post-quantum-key` (then set `signing.hybrid`).

### Other endpoints

- `GET /health` - readiness, the DID, the key source, the validity settings, and the time of the last signature
- `GET /did` - return the configured DID and verification method
- `GET /pubkey` - return the Multikey-encoded public keys
- `GET /.well-known/did.json` - the DID document for the signing key
- `POST /sign/hybrid` - explicit post-quantum signing endpoint
- `POST /sign/content` - sign page content for the browser extension (only with `signing.consent` on)

With `network.allowedOrigins` set, a request with any other `Origin` header is a
403 before anything runs, and every browser request needs the token (the sidecar
makes one in `~/.vouch/sidecar-token` when none is set). With `signing.consent`
on, the sidecar asks the person before it signs content for a page: `first-use`
asks once per caller, and `always` asks every time.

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

1. **Prompt injection cannot exfiltrate keys.** Even if the LLM is
   jailbroken to leak its context, the private key is in a separate
   process, not in the context.
2. **Polyglot stacks** can all share one signing service without each
   embedding a key.
3. **Key rotation** happens in one place, not N places.

## Deployment patterns

### Docker

```dockerfile
FROM golang:1.22 AS build
WORKDIR /src
COPY . .
RUN go build -o /vouch-sidecar ./cmd/vouch-sidecar

FROM gcr.io/distroless/static
COPY --from=build /vouch-sidecar /vouch-sidecar
ENTRYPOINT ["/vouch-sidecar"]
```

The published image does this for you. Mount the identity folder and the policy
read-only:

```bash
docker run --rm -p 127.0.0.1:8877:8877 \
  --user "$(id -u):$(id -g)" -e HOME=/home/vouch \
  -e VOUCH_SIDECAR_TOKEN -e VOUCH_POLICY=/home/vouch/vouch-policy.json \
  -v "$HOME/.vouch/keys:/home/vouch/.vouch/keys:ro" \
  -v "$PWD/vouch-policy.json:/home/vouch/vouch-policy.json:ro" \
  ghcr.io/vouch-protocol/sidecar:0.4.0 --host 0.0.0.0
```

Inside a container the sidecar listens on all addresses for the port mapping to
reach it, so it needs `VOUCH_SIDECAR_TOKEN`. In a Kubernetes pod, where the agent
shares localhost with the sidecar, leave `--host` and the token out.

### Kubernetes sidecar container

Run as a sidecar in the same pod as the LLM application container.
They share `localhost` so the LLM never reaches outside the pod for
signing. Mount the private key from a secret.

### KMS-backed

Pass `--kms` (or `--key kms:...`, or `VOUCH_KEY=kms:aws:...`) with a cloud key and the sidecar signs with Ed25519 keys in AWS KMS
or Google Cloud KMS. The private key never leaves the service, and every
signature the service returns is checked against the key's public half before
it is used.

```bash
vouch-sidecar --kms aws:alias/vouch-agent --did did:web:agent.example.com
vouch-sidecar --kms gcp:projects/p/locations/global/keyRings/vouch/cryptoKeys/agent/cryptoKeyVersions/1
```

The sidecar uses the usual AWS
credential chain, or Google application default credentials. Without `--did`
it signs as a `did:key` of the key's public half, and a `--did` that is the
did:key of a different key is refused. `--kms` cannot be combined with `--key`,
`--dev`, `signing.hybrid` or `-s/--sensitive`. A cloud key signs
Ed25519 proofs only, so `/sign/hybrid` with a cloud key answers 409, and the
post-quantum key stays with a saved identity.

AWS keys use key spec `ECC_NIST_EDWARDS25519` with key usage `SIGN_VERIFY`, and
the caller needs `kms:Sign` and `kms:GetPublicKey`. The region comes from a key
ARN, from `AWS_REGION` or from the AWS config file. The sidecar signs with the
key ARN the service reports, so moving an alias to another key later cannot
swap the key it signs with.
Google keys use purpose `ASYMMETRIC_SIGN` with algorithm `EC_SIGN_ED25519`, name a
key version, and need `roles/cloudkms.signerVerifier`. Each call to the key
service is bounded at 10 seconds. Azure Key Vault and Azure Managed HSM do not
offer Ed25519 keys, so they cannot sign these credentials.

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

## Modules quick-map

| Package | Purpose |
|---|---|
| `signer` | Credential issuance and verification (Ed25519 and the post-quantum proof set) |
| `signer.NewStatusList`, etc. | BitstringStatusList primitives |
| `cmd/vouch-sidecar` | HTTP daemon entrypoint |
