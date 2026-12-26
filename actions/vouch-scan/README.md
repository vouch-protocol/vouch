# Vouch Gatekeeper leak check (GitHub Action)

A drop-in GitHub Action that runs `vouch scan` on every pull request and fails
the check if it finds leaked Vouch key material: a private key in a file, a seed
in an environment variable, or a DID document that accidentally carries a private
key. It is the Action half of the Gatekeeper; the [GitHub App](../../github-app/)
is the other half for org-wide installs and richer PR comments.

## Usage

Add this workflow to your repository at `.github/workflows/vouch-leak-check.yml`:

```yaml
name: Vouch leak check
on: [pull_request]

jobs:
  leak-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: vouch-protocol/vouch/actions/vouch-scan@main
```

That is the whole setup. The check turns red on a detected leak.

## Inputs

| Input | Default | Description |
|---|---|---|
| `path` | `.` | Path to scan. |
| `severity` | `critical` | Fail when a finding is at or above this severity (`critical`, `high`, `medium`, `low`). |
| `version` | latest | Pin a specific `vouch-protocol` version. |

Example pinning the version and lowering the threshold:

```yaml
      - uses: vouch-protocol/vouch/actions/vouch-scan@main
        with:
          severity: high
          version: "1.6.3"
```

## What it detects

The same engine as the `vouch scan` CLI and the Gatekeeper App: Ed25519 private
JWKs with their members in any order, saved identities and key files, private
Multikeys, PEM signing keys, seed environment variables, post-quantum private
keys, recovery shares, and DID documents that mistakenly include private key
material. It looks inside folders such as `.github` and `.vscode` too.

The build log stays safe to share. Each finding names the kind of key, the file,
the line and a short hash, and shows the key itself as `[hidden]`.

The check also fails when a file or folder could not be read. So a clean
result means every file it looks at was read. A link to a folder outside the
scan is not followed: the log names it, and the folder it leads to can be
scanned on its own. Files of any size are read. It
leaves out build output, installed packages and tool caches (such as `.git`,
`node_modules`, `.venv`, `build`, `dist`, `target` and `.cache`), lock files
and files of a binary format, such as pictures. See
[PAD-058](../../docs/disclosures/PAD-058-automated-key-rotation-on-leak-detection.md)
for the detection pattern set.
