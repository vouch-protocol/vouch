# Scripts

Maintainer tools for Vouch Protocol. Most of them run in the GitHub workflows.
The ones below run on the maintainer's own machine, because they need the
root key, and the root key never goes into CI.

## Re-minting the root grants

The root identity, `did:web:vouch-protocol.org`, signs four public files:

| File | What it is |
|---|---|
| `contributors/delegation.json` | The grant that lets `did:web:vouch-protocol.org:contributors` sign contributor badges |
| `adopters/delegation.json` | The grant that lets `did:web:vouch-protocol.org:adopters` sign adopter certificates |
| `conformance/delegation.json` | The grant that lets `did:web:vouch-protocol.org:conformance` sign conformance badges |
| `website/public/credentials/status/org-1.json` | The root status list, where the root revokes what it signed |

Think of a grant as a signed letter from the root: "this issuer may sign
badges of this kind, under this address, until this date". Every badge carries
its letter, so anyone can follow a badge back to the root.

A grant names the issuer it authorizes as its `delegatee` and gives it
`attest` under one resource. Nothing else: no badge workflow delegates further,
so the grant does not allow it.

### The root's earlier name

Before the move to .org the root signed as `did:web:vouch-protocol.com`. It is
the same key under an older name. Each badge signed then carries its grant
inside it, so it needs only the .com DID documents to keep checking out. They
stay published, with the same keys, under `website/public/.well-known/com/`,
and the `vouch-com-domain` Worker answers them on vouch-protocol.com.

Each DID document names its twin under `alsoKnownAs`. A verifier still checks
every badge against its own issuer's document: a badge signed as .com never
passes as .org, or the other way round. Nothing under the .com name is signed
again.

The adopter grant's resource, `https://vouch-protocol.com/adopters`, keeps its
.com spelling. It is a name inside signed grants and certificates, not a web
page, and changing it would put every adopter certificate signed before the
move outside the new grant.

### Deploy the Worker first

The .com DID documents move to `website/public/.well-known/com/`, and the
Worker is what maps the old addresses to them. Deploy it before this change
reaches main:

```
cd com-domain-worker && npx wrangler login && npx wrangler deploy
```

Then check that vouch-protocol.com still answers with its own name:

```
curl -s https://vouch-protocol.com/.well-known/did.json | grep '"id"'
```

It must print `"id": "did:web:vouch-protocol.com"`.

### Post-quantum keys for the badge issuers

Every .org signer lists an ML-DSA-44 key (`#key-2`) under `assertionMethod`, so
everything it signs carries both signatures and a verifier requires both. Give
the contributor and adopter issuers theirs once, in one line:

```
python scripts/add_issuer_mldsa_key.py --secret-dir ~/vouch-issuer-keys
```

For each issuer it makes a new key pair, lists the public key in the issuer's
.org DID document, and saves the secret, readable only by you, as
`<issuer>-mldsa.key` in the folder you name. Then it prints the two
`gh secret set` lines that give the secrets to the badge workflows. It never
replaces a key that is already listed.

The secrets and the keys can land in either order. A badge workflow uses the
secret only once the issuer's document lists `#key-2`, and from then on it
refuses to sign without it.

### The one line

From the repository root, with the root's two key files:

```
python scripts/remint_root_grants.py --key-file /path/to/root-key.json --mldsa-secret /path/to/root-mldsa.key
```

The Ed25519 key can also come from the local keystore (`--identity`, which
finds the root saved under either name), or from `VOUCH_KEY`. A locked
identity opens with `VOUCH_KEY_PASSPHRASE`, or asks for the passphrase. The
ML-DSA-44 secret (base64) can also come from `VOUCH_MLDSA_SECRET_KEY`. When
either is missing, the script stops and prints the line above.

### What it does

1. Checks that the keys are the ones the root DID document lists at `#key-1`
   and `#key-2`. Any other key is refused before anything is signed.
2. Checks the published status list against the root DID document and reads
   its revoked bits. On the first run there is none yet, and it starts one.
3. Signs the three grants (valid ten years) and the status list (valid 90
   days, every revoked bit kept), each with both signatures.
4. Keeps `#key-2` listed under `assertionMethod`. It is never taken out.
5. Checks every new file and every project DID document, and mints a test
   badge under each new grant with the real mint scripts and throwaway issuer
   keys. Each test badge must verify back to the root.
6. Only then writes the files, checks them once more from disk, and prints
   the next steps.

### Try it first

```
python scripts/remint_root_grants.py --dry-run
```

The dry run does every step in a temporary folder with throwaway keys. It
reads no key and never touches the repository. It also shows the refusals: a
key that is not the root's, a run without the ML-DSA-44 secret, a second
ML-DSA-44 key, a widened grant, an Ed25519-only grant, a badge from another
trusted root.

### Afterwards

1. Commit the files the script lists, and merge them to main. The site deploy
   publishes the DID document and the status list. The script has already
   checked them once more from disk.
2. A badge signed before carries the grant it was signed under, and keeps
   verifying.
3. Re-sign the status list before it runs out (every 90 days):

   ```
   python scripts/sign_root_status_list.py --key-file /path/to/root-key.json --mldsa-secret /path/to/root-mldsa.key
   ```

   `--revoke INDEX` sets a bit. A set bit is never cleared.

### How the badge workflows check a badge

Each badge workflow runs `python scripts/verify_root_chain.py --badge
credential.json` before it publishes. The check is offline, against the DID
documents in that commit, and the badge passes only when its chain leads back
to `did:web:vouch-protocol.org` (or, for a badge signed before the move,
`did:web:vouch-protocol.com`). The issuer is always the one its grant names,
and only the project's own issuer of that kind is accepted.

Every .org DID document must list an ML-DSA-44 key under `assertionMethod`, and
so must both conformance documents and both root documents. A change that
drops one fails `verify_root_chain.py`.

## The developer reference

`scripts/reference/` builds the developer reference on the website
(`/reference/`) from the code, so it always matches the release:

| Script | What it reads | What it writes |
|---|---|---|
| `gen_policy.py` | `schemas/vouch-policy-1.json`, the Python policy loader, `tests/policy_files/error_vectors.json` | every policy key, with its default and its refusals |
| `gen_cli.py` | the `vouch` argparse definitions, `vouch/cli/_examples.py`, the Go sidecar's flags | every command and flag |
| `gen_sidecar.py` | the Go sidecar's route table, `sidecar_routes.py` | `go-sidecar/openapi.json` and the route pages |
| `gen_refusals.py` | the guard, the rules, the Rust core, the shared vectors, `refusals.json` | every refusal reason, with its meaning and fix |
| `gen_sdks.py` | the .NET, JVM and Swift wrapper source | their public members and doc comments |
| `gen_api_docs.py` | the `vouch` package (pdoc) and the TypeScript SDK (TypeDoc) | the Python and TypeScript API pages |

Regenerate everything with one line, and commit what changes:

```
python3 scripts/reference/build_all.py
```

`--check` fails when a file is stale; CI runs it (`.github/workflows/reference.yml`)
along with `tests/test_reference.py`. The API pages are built before each
website deploy and are not committed.
