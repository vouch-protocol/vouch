# Sidecar: one program for every language

The Vouch Protocol sidecar is a separate program that holds an agent's signing key. Use it whenever an AI model drives your agent.

The process running the model asks the sidecar for signatures over HTTP. It never holds the key itself. So a prompt injection (text that tricks the model into doing something else) can't steal the key, because the key isn't there.

There is one sidecar: the Go binary `vouch-sidecar`. Python and TypeScript don't carry their own copies. They find that binary and start it, and each has a small client that asks it to sign.

## What you use from each language

| From | Start the sidecar | Ask it to sign |
|---|---|---|
| Go, or any language | `vouch-sidecar --policy vouch-policy.json` (or the container image `ghcr.io/vouch-protocol/sidecar`) | `POST /sign` over HTTP |
| Python | `vouch sidecar` (finds and starts the binary) | `vouch.servers.sidecar.SidecarClient` |
| TypeScript | `npx vouch-sidecar-ts` (finds and starts the binary) | `SidecarClient` from `@vouch-protocol-official/sdk` |

The launchers look for the binary in this order:

1. `VOUCH_SIDECAR_BIN`.
2. `vouch-sidecar` on the PATH.

You can get the binary three ways:

- From a `sidecar-v*` release on GitHub. There's one per platform, with a `SHA256SUMS` file to check it against.
- From the container image.
- By building it from source with `go-sidecar/build-native.sh`.

If `vouch sidecar` finds no binary, it downloads the release binary for you and checks it before running it.

## Why one sidecar

The sidecar guards the key, so it's the part that matters most for security. The less code it has, the easier it is to check.

The Go binary is a few thousand lines of audited code with no runtime dependencies. Every language uses this same small program.

That also means every language gets the same answer to the same signing request. Nothing can drift between runtimes. If your auditor asks about the sidecar, this is the one to point at.

## What it reads

The sidecar needs one policy file, `vouch-policy.json`, and won't start without it. It finds the file from `--policy`, else `VOUCH_POLICY`, else `./vouch-policy.json`.

The file has three parts the sidecar uses:

- `rules` say what the sidecar may sign for its own DID.
- `signing` sets:
  - how long a credential lasts (`defaultValidity`, `maxValidity`),
  - whether it signs with the post-quantum proof set (`hybrid`),
  - browser consent (`consent`: `never`, `first-use`, `always`).
- `network` says which browser origins (`allowedOrigins`, including `chrome-extension://...` and `moz-extension://...`) and host names (`allowedHosts`) it answers.

The key comes from one of these:

- `VOUCH_KEY` or `--key`: a key file, `keyring:<did>`, `kms:aws:<key>`, `kms:gcp:<key version>`, or `ephemeral` for a throwaway key.
- The identity `vouch init` saved.

`-s` / `--sensitive` stops the start in this release.

Checking heartbeat sessions isn't the sidecar's job. That lives in its own service, `vouch validator`. Cloud keys come through `VOUCH_KEY=kms:aws:<key>` or `kms:gcp:<key version>`.

## The HTTP API

- `GET  /health` - readiness, the DID, the key source and the validity settings
- `GET  /did` - the sidecar's DID
- `GET  /pubkey` - the public keys as Multikeys
- `GET  /.well-known/did.json` - the DID document
- `POST /sign` - sign an intent and return a Verifiable Credential. It takes `intent` and may add `validSeconds` (a whole number above zero), `reputationScore`, `credentialStatus` and `parentCredential` (a grant or grant chain, root first). A field it doesn't know is a 400 that names it. With `VOUCH_GRANT=grant.json` set, the sidecar signs every credential under that grant, and the request leaves `parentCredential` out
- `POST /sign/hybrid` - the same, with the post-quantum proof set
- `POST /sign/content` - sign page content for the browser extension (only with `signing.consent` on)

## Switching where the sidecar runs

An agent that talks to a sidecar on your laptop can talk to one in production with one environment variable change:

**macOS / Linux**

```bash
export VOUCH_SIDECAR_URL=http://localhost:8877
```

**Windows (PowerShell)**

```powershell
$env:VOUCH_SIDECAR_URL = "http://localhost:8877"
```

The agent code doesn't change. Two things do:

- The DID. Production agents use a real did:web rooted on your domain.
- The key. Production loads it from KMS (a cloud key service).

When the sidecar isn't on the loopback address (your own machine), set `VOUCH_SIDECAR_TOKEN` and send it as `Authorization: Bearer <token>`. Over plain http the SDK clients send a token only to a nearby sidecar: one on this machine, at a private address such as 172.18.0.2, or named by one word with no dot, such as `vouch-sidecar`. Give a sidecar anywhere else an https address.
