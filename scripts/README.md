# Scripts

Maintainer tools for Vouch Protocol. Most of them run in the GitHub workflows.
The ones below run on the maintainer's own machine, because they need the
root key, and the root key never goes into CI.

## Re-minting the root grants

The root identity, `did:web:vouch-protocol.com`, signs four public files:

| File | What it is |
|---|---|
| `contributors/delegation.json` | The grant that lets `did:web:vouch-protocol.com:contributors` sign contributor badges |
| `adopters/delegation.json` | The grant that lets `did:web:vouch-protocol.com:adopters` sign adopter certificates |
| `conformance/delegation.json` | The grant that lets `did:web:vouch-protocol.com:conformance` sign conformance badges |
| `website/public/credentials/status/1.json` | The root status list, where the root revokes what it signed |

Think of a grant as a signed letter from the root: "this issuer may sign
badges of this kind, under this address, until this date". Every badge carries
its letter, so anyone can follow a badge back to the root.

A grant names the issuer it authorizes as its `delegatee` and gives it
`attest` under one resource. Nothing else: no badge workflow delegates further,
so the grant does not allow it.

### The one line

From the repository root, with the root key file:

```
python scripts/remint_root_grants.py --key-file /path/to/root-key.json
```

The key can also come from the local keystore (`--identity`), or from
`VOUCH_KEY`. A locked identity opens with `VOUCH_KEY_PASSPHRASE`, or
asks for the passphrase.

To sign everything with a post-quantum proof as well:

```
python scripts/remint_root_grants.py --key-file /path/to/root-key.json --post-quantum --mldsa44-secret /path/to/root-mldsa44.key
```

The ML-DSA-44 secret is the base64 file `scripts/mint_delegation.py` saves. It
can also come from `VOUCH_MLDSA44_SECRET_KEY`, or from the identity's own
post-quantum key. `--mldsa44-secret-out FILE` makes a new one when there is
none.

### What it does

1. Checks that the key is the one the root DID document lists at `#key-1`.
   Any other key is refused before anything is signed.
2. Checks the published status list against the root DID document and reads
   its revoked bits.
3. Signs the three grants (valid ten years) and the status list (valid 90
   days, every revoked bit kept).
4. Works out the root DID document. `#key-2`, the root's ML-DSA-44 key, goes
   under `assertionMethod` only when `--post-quantum` signed everything the
   root signs. Otherwise it stays out, because once it is listed every
   verifier requires a post-quantum proof on everything the root signs. The
   script prints which way it went and why.
5. Checks every new file against the new root DID document, and mints a test
   badge under each new grant with the real mint scripts and a throwaway
   issuer key. Each test badge must verify with `did:web:vouch-protocol.com`
   as the trusted root.
6. Only then writes the files, checks them once more from disk, and prints
   the next steps.

### Try it first

```
python scripts/remint_root_grants.py --dry-run
```

The dry run does every step in a temporary folder with a throwaway root key. It reads no key and never touches the repository. It also shows the
refusals: a key that is not the root's, a badge under a grant without a
delegatee, a widened grant, a badge from another trusted root. Add
`--post-quantum` to try that path too.

### Afterwards

1. Check the files offline against the root DID document:
   `python scripts/verify_root_chain.py`
2. Commit the files the script lists, and merge them to main. The site deploy
   publishes the DID document and the status list.
3. Re-issue the published badges, so each one carries the new grant:
   `python scripts/reissue_badges.py --run`
   On its own, `python scripts/reissue_badges.py` lists the workflow runs
   first. They run one at a time, because each one commits to main. Each
   adopter run also posts the new certificate on the adopter's discussion.
4. Re-sign the status list before it runs out (every 90 days):
   `python scripts/sign_root_status_list.py --key-file /path/to/root-key.json`
   It signs with a proof set when the root DID document lists `#key-2`, and
   `--revoke INDEX` sets a bit. A set bit is never cleared.

### How the badge workflows check a badge

Each badge workflow runs `python scripts/verify_root_chain.py --badge
credential.json` before it publishes. The check is offline, against the DID
documents in that commit, and the badge passes only when its chain leads back
to `did:web:vouch-protocol.com`. An issuer whose DID document lists a
post-quantum key, like the conformance issuer, must sign its badges with both
proofs.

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
