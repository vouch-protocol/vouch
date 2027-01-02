# Releasing and publishing

Each language SDK publishes from its own tag-triggered GitHub Actions workflow,
so you release one ecosystem at a time by pushing a tag. Every workflow can also
be run by hand from the Actions tab (workflow_dispatch).

## Tag conventions

| Push this tag | Workflow | Publishes |
|---|---|---|
| `rust-vX.Y.Z` | publish-crates.yml | `vouch-core`, `vouch-core-uniffi` to crates.io |
| `dotnet-vX.Y.Z` | publish-nuget.yml | `VouchProtocol.Core` to NuGet.org |
| `jvm-vX.Y.Z` | publish-maven.yml | `io.github.vouch-protocol:vouch-core` to Maven Central |
| `swift-vX.Y.Z` | swift-xcframework.yml | VouchCore XCFramework to GitHub Releases |
| `c-vX.Y.Z` | publish-c.yml | native libs + `vouch_core.h` to GitHub Releases |
| `npm-vX.Y.Z` | publish-npm.yml | `core-wasm`, `sdk`, `api-client` and `mcp-guard` to npm |
| `py-vX.Y.Z` | publish-pypi.yml | `vouch-protocol`, `vouch-api-client` and `vouch-mcp-signer` to PyPI |
| `sidecar-vX.Y.Z` | publish-sidecar-binaries.yml | `vouch-sidecar` binaries for five platforms, plus `SHA256SUMS`, to GitHub Releases |

Example: `git tag rust-v0.1.1 && git push origin rust-v0.1.1`.

Bump the version in the relevant manifest (Cargo.toml, .csproj, build.gradle.kts,
package.json, pyproject.toml) before tagging. The npm and PyPI workflows skip
versions that already exist, so re-running is safe.

The TypeScript SDK also keeps its version in `packages/sdk-ts/src/version.ts`.
Use `npm version <number>` in `packages/sdk-ts` and both files change
together. If you edit package.json by hand, run
`node scripts/write-version.mjs` there too, and commit both files.

## Picking a version number

Every package uses three numbers, MAJOR.MINOR.PATCH, like 4.4.1. We move them slowly.

- **The last number (patch)** is the usual one. It covers bug fixes, security fixes, clearer error messages, docs, and support for a newer version of something Vouch Protocol already works with.
- **The middle number (minor)** goes up only when a release adds something new you can use, such as a new command, function or option. New features wait and ship together.
- **The first number (major)** goes up only when you would have to change your own code or files to keep working. This is rare, and such changes ship together.
- There is no fourth number.
- Each package has its own version. A package that did not change keeps its number, so the Python, npm, Rust and .NET versions do not have to match.
- When in doubt, we pick the smaller step. The changelog lists every change in behavior, even in a patch release.

## Sidecar binaries come first

`vouch sidecar` (Python) and `vouch-sidecar-ts` (TypeScript) download the Go
sidecar binary from a `sidecar-vX.Y.Z` release. Each package carries its own
copy of that release's SHA-256 hashes (`vouch/servers/sidecar/sidecar-hashes.json`
and `packages/sdk-ts/src/sidecar/sidecar-hashes.json`), and refuses a download
that does not match them. So a release that changes the sidecar goes in this
order:

1. Set the version in `go-sidecar/cmd/vouch-sidecar/main.go`, and the same
   version as `SIDECAR_VERSION` in `vouch/servers/sidecar/launcher.py` and
   `packages/sdk-ts/src/sidecar/launcher.ts`.
2. Push the `sidecar-vX.Y.Z` tag and wait for the release to carry all five
   binaries and `SHA256SUMS`.
3. Pin the hashes: `python scripts/pin_sidecar_hashes.py X.Y.Z`. It reads the
   release's `SHA256SUMS`, checks every platform is listed, and writes both pin
   files. It never changes a hash already pinned for that version unless you
   pass `--replace`.
4. Commit the two pin files, then tag the Python (`py-v*`) and TypeScript
   (`npm-v*`) releases.

Until step 3 runs, the pin files hold no entry for the version, and the
launchers refuse to download it. The PyPI and npm publish workflows run
`python3 scripts/check_sidecar_pins.py` first and stop when either pin file
lacks the launchers' `SIDECAR_VERSION` or any of its five binaries.

## After a Python release: move the "new in" marks

The developer reference on the website is built from main, so it shows the
next release. Anything the last release did not have is marked "new in" the
next number. After you push a `py-v*` tag, move those marks on:

1. `python3 scripts/reference/released.py py-vX.Y.Z --next A.B.C`, with the tag
   you just pushed and the number the next release will carry.
2. `python3 scripts/reference/build_all.py`, then commit the changes.

## Required repository secrets

Add these under Settings, Secrets and variables, Actions:

| Secret | Used by | Where to get it |
|---|---|---|
| `CARGO_REGISTRY_TOKEN` | crates | crates.io, Account Settings, API Tokens |
| `NUGET_API_KEY` | nuget | nuget.org, API Keys |
| `CENTRAL_USERNAME`, `CENTRAL_PASSWORD` | maven | Sonatype Central Portal user token |
| `GPG_PRIVATE_KEY`, `GPG_PASSPHRASE`, `GPG_KEY_ID` | maven | your release GPG key (Central requires signed artifacts) |
| `NPM_TOKEN` | npm | npmjs.com, Access Tokens, Automation |
| `PYPI_API_TOKEN` | pypi | pypi.org, Account, API tokens |

C/C++ and Swift use the built-in `GITHUB_TOKEN`, so they need no extra secret.

## One-time setup

- **Maven Central**: the `io.github.vouch-protocol` namespace is verified in the Central
  Portal. Only a `jvm-v*` tag uploads. A manual run of the Publish Maven Central workflow
  only builds the jar for all five platforms, checks the bundle and keeps it as an artifact.
  The two Linux libraries in the jar need glibc 2.17 or newer, and the workflow checks it.
- **Maven Central signing key**: Central checks each signature against a public keyserver,
  so put the public half of the release key on keyserver.ubuntu.com once:
  `gpg --keyserver keyserver.ubuntu.com --send-keys KEYID`
- **Swift Package Index**: submit `https://github.com/vouch-protocol/vouch` once at
  swiftpackageindex.com/add-a-package so the package is discoverable.

## Already published

npm (`@vouch-protocol-official/sdk`, `/api-client`, `/core-wasm`, `/mcp-guard`) and PyPI
(`vouch-protocol`, `vouch-api-client`, `vouch-mcp-signer`) are live. These workflows make
future releases a single tag push instead of a manual upload.
