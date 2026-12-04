# Sidecar: one program for every language

The Vouch Protocol sidecar is the separate process that holds an agent's signing
key. The LLM-running process calls it over HTTP for signatures. Because the key
lives in a different process from the LLM, prompt injection cannot exfiltrate
what is not there.

There is one sidecar: the Go binary `vouch-sidecar`. Python and TypeScript do
not carry their own copies. They find that binary and start it, and each has a
small client that asks it to sign.

## What you use from each language

| From | Start the sidecar | Ask it to sign |
|---|---|---|
| Go, or any language | `vouch-sidecar --policy vouch-policy.json` (or the container image `ghcr.io/vouch-protocol/sidecar`) | `POST /sign` over HTTP |
| Python | `vouch sidecar` (finds and starts the binary) | `vouch.servers.sidecar.SidecarClient` |
| TypeScript | `npx vouch-sidecar-ts` (finds and starts the binary) | `SidecarClient` from `@vouch-protocol-official/sdk` |

The launchers look at `VOUCH_SIDECAR_BIN` first, then `vouch-sidecar` on the
PATH. Get the binary from a `sidecar-v*` release on GitHub (one per platform,
with a `SHA256SUMS` file to check it against), the container image, or build it
from source with `go-sidecar/build-native.sh`. `vouch sidecar` downloads the
release binary for you when it finds none, and checks it before running it.

## Why one sidecar

The sidecar is security-critical. The smaller and more auditable its code
surface, the better it does its job. The Go binary is a few thousand lines of
audited code with no runtime dependencies, so every language gets the same small
program. That also means every language gets the same answer to the same
signing request, with nothing to drift between runtimes. If your auditor will ask
about the sidecar, this is the one to point at.

## What it reads

The sidecar needs one policy file, `vouch-policy.json` (`--policy`, else
`VOUCH_POLICY`, else `./vouch-policy.json`), and does not start without it:

- `rules` say what the sidecar may sign for its own DID.
- `signing` sets how long a credential lasts (`defaultValidity`, `maxValidity`),
  whether it signs with the post-quantum proof set (`hybrid`), and browser
  consent (`consent`: `never`, `first-use`, `always`).
- `network` says which browser origins (`allowedOrigins`, including
  `chrome-extension://...` and `moz-extension://...`) and host names
  (`allowedHosts`) it answers.

The key comes from `VOUCH_KEY` or `--key` (a key file, `keyring:<did>`,
`kms:aws:<key>`, `kms:gcp:<key version>`, or `ephemeral` for a throwaway key), or
from the identity `vouch init` saved. `-s` / `--sensitive` stops the start in
this release.

Heartbeat session validation lives outside the sidecar, in its own service,
`vouch validator`. Cloud keys come through `VOUCH_KEY=kms:aws:<key>` or
`kms:gcp:<key version>`.

## The HTTP API

- `GET  /health` - readiness, the DID, the key source and the validity settings
- `GET  /did` - the sidecar's DID
- `GET  /pubkey` - the public keys as Multikeys
- `GET  /.well-known/did.json` - the DID document
- `POST /sign` - sign an intent, return a Verifiable Credential. It takes
  `intent` and may add `validSeconds` (a whole number above zero),
  `reputationScore`, `credentialStatus` and `parentCredential` (a grant or grant
  chain, root first). A field it does not know is a 400 that names it
- `POST /sign/hybrid` - the same, with the post-quantum proof set
- `POST /sign/content` - sign page content for the browser extension (only with
  `signing.consent` on)

## Switching where the sidecar runs

An agent that talks to a sidecar on your laptop can talk to one in production
with one env-var change:

**macOS / Linux**

```bash
export VOUCH_SIDECAR_URL=http://localhost:8877
```

**Windows (PowerShell)**

```powershell
$env:VOUCH_SIDECAR_URL = "http://localhost:8877"
```

The agent code does not change. The DID changes (production agents use a real
did:web rooted on your domain), and the key material changes (production loads
from KMS). Off the loopback address, set `VOUCH_SIDECAR_TOKEN` and send it as
`Authorization: Bearer <token>`.
