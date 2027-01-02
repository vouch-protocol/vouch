# Contributing to Vouch Protocol

Thank you for your interest in contributing to Vouch Protocol! This document provides guidelines and instructions for contributing.

The [developer reference](https://vouch-protocol.org/reference/) lists every policy key, command-line flag, sidecar route, refusal reason and public function. It is generated from the code by `scripts/reference/`, and CI checks it. When you add one of these, give it a plain description and an example (a docstring `Example:` section, an `@example` in TypeScript, help text and an entry in `vouch/cli/_examples.py` for a command), then run `python3 scripts/reference/build_all.py` and commit what it changes.

## 📋 Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [How to Contribute](#how-to-contribute)
- [Development Setup](#development-setup)
- [Pull Request Process](#pull-request-process)
- [Coding Standards](#coding-standards)
- [DCO Sign-Off](#dco-sign-off)

## Code of Conduct

This project follows our [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you agree to uphold this code.

## Getting Started

1. **Fork** the repository on GitHub
2. **Clone** your fork locally
3. **Create a branch** for your changes
4. **Make your changes** with tests
5. **Submit a pull request**

## How to Contribute

### Reporting Bugs

- Check if the bug is already reported in [Issues](https://github.com/vouch-protocol/vouch/issues)
- If not, create a new issue with:
 - Clear title and description
 - Steps to reproduce
 - Expected vs actual behavior
 - Python version and OS

### Suggesting Features

- Open a [Discussion](https://github.com/vouch-protocol/vouch/discussions) first
- Describe the use case and expected behavior
- If approved, create an issue to track implementation

### Security Vulnerabilities

Please see our [Security Policy](SECURITY.md) for reporting security issues. **Do not** open public issues for security vulnerabilities.

## Development Setup

### Option A - GitHub Codespaces (recommended)

The repository ships a devcontainer, so Codespaces gives you a ready-made
environment with no local build dependencies to worry about.

1. Click **Code → Open with Codespaces → New codespace** on the repository page.
2. Wait for the container to build. Dependencies are installed automatically, and the terminal prints the test command when ready.
3. When the terminal attaches, run the test suite:

```bash
pytest tests/ -v
```

A passing run ends with a summary line such as:

```
===== X passed, 0 failed in X.XXs =====
```

That's it - you're ready to make changes.

---

### Option B - Local setup

**Prerequisites:** Python 3.9 or newer.

**1. Clone your fork**

```bash
git clone https://github.com/YOUR_USERNAME/vouch.git
cd vouch
```

**2. Create and activate a virtual environment**

```bash
python -m venv venv
# macOS / Linux
source venv/bin/activate
# Windows (PowerShell)
venv\Scripts\Activate.ps1
```

**3. Install development dependencies**

The `[dev]` extra installs `pytest` and the other tools needed to run tests locally.

The protocol rules run in the Rust core (`core/vouch-core`), which the Python
package loads as its `vouch._core` extension. An install from the source tree
builds it with maturin, so you need a Rust toolchain (https://rustup.rs) first.
After you change Rust code, run the same install again to rebuild it.

```bash
pip install -e ".[dev]"
```

To run Ruff before each commit, install the hooks once per clone:

```bash
pip install pre-commit
pre-commit install
```

**3a. Where things live**

`import vouch` loads three modules and gives 46 names. Everything else is at its full module path, and a test (`tests/test_package_layout.py`) holds the rules:

| Folder | What it holds |
|---|---|
| `vouch/` (top level), `crypto/`, `did/`, `net/`, `keys/`, `identity/`, `delegation/`, `status/`, `heartbeat/`, `accountability/` | The core. It never imports a profile, a server, a tool or an integration |
| `vouch/guard/`, `vouch/policy/` | The one guard engine with its adapters, and the policy file reader |
| `vouch/profiles/` | Opt-in profiles: `robotics`, `pacing`, `budgets`, `reputation`, `media`, `transport`, `reasoning` |
| `vouch/servers/` | `sidecar` (the launcher and client for the Go sidecar), `mcp_signer`, `vitals`, `media` |
| `vouch/tools/` | Operator tools: `fence`, `scan`, `onboard`, `conformance` and others |
| `vouch/integrations/` | Framework signers (`langchain`, `crewai`, `openai` and the rest) |
| `go-sidecar/`, `packages/sdk-ts/`, `core/` | The Go sidecar and signer, the TypeScript SDK, and the Rust core with its WASM and C bindings |

Lint bans the removed module paths (ruff `TID251`), so a stale import fails with the new path in its message. A new module goes where the table says, and a new extra goes in `pyproject.toml` with a missing-extra message that names it.

**The TypeScript SDK from source.** `cd packages/sdk-ts && npm install && npm run build` builds it against the WASM core on npm. When your copy needs a newer core than npm has (the build stops with a type error), run `npm run build:local` there instead. It builds `core/wasm` from your copy, with the `wasm32-unknown-unknown` target and wasm-pack added when missing, uses it without changing `package.json`, and builds the SDK. Run it again after any `npm install`.

Tests that start the real sidecar need the Go binary: build it with `bash build-native.sh` and then `go build -o vouch-sidecar ./cmd/vouch-sidecar` in `go-sidecar/` and set `VOUCH_SIDECAR_BIN` to it, or those tests skip. A service needs a policy file, so the helper in `tests/_go_sidecar.py` writes one for each test.

**4. Run the test suite**

```bash
pytest tests/ -v
```

A passing run ends with a summary line such as:

```
===== X passed, 0 failed in X.XXs =====
```

---

### Troubleshooting
 
**`_cffi_backend` / cryptography build error**
 
If you see an error referencing `_cffi_backend` or a failed build of the
`cryptography` package, pip likely fell back to compiling it from source.
Upgrading pip first usually pulls a prebuilt wheel and avoids the compile step:
 
```bash
pip install --upgrade pip
pip install -e ".[dev]"
```
 
If the error persists, install the system build tools and retry:
 
```bash
# Debian / Ubuntu
sudo apt-get install build-essential libffi-dev python3-dev
```
 
If you'd rather not deal with local build dependencies at all, switch to
**Option A (Codespaces)** - the devcontainer has everything pre-installed.

## Pull Request Process

1. **Create a branch** from `main`:
  ```bash
  git checkout -b feature/your-feature-name
  ```

2. **Make changes** and add tests

3. **Run tests** to ensure everything passes:
  ```bash
  pytest tests/ -v
  ```

4. **Commit with DCO sign-off** (required):
  ```bash
  git commit -s -m "feat: Add your feature description"
  ```

5. **Push** to your fork:
  ```bash
  git push origin feature/your-feature-name
  ```

6. **Open a Pull Request** against `main`

### Commit Message Format

We follow [Conventional Commits](https://www.conventionalcommits.org/):

```
type(scope): description

[optional body]

Signed-off-by: Your Name <your.email@example.com>
```

Types:
- `feat`: New feature
- `fix`: Bug fix
- `docs`: Documentation only
- `test`: Adding tests
- `refactor`: Code change that neither fixes a bug nor adds a feature
- `chore`: Maintenance tasks

## Changing cross-language behaviour

Some behaviour is implemented separately in Python, TypeScript, Go and the Rust
core, and then *asserted* again in the Swift, JVM, .NET and C++ wrapper test
suites. The robotics conformance profiles
(`vouch/profiles/robotics/conformance.py` and its three siblings) are the clearest case.

Two things routinely catch people out:

- **The shared interop vector pins the report FORMAT, not the BEHAVIOUR.**
  Reproducing `expected_conformance_report` and its digest proves the languages
  agree on serialisation. It does not prove a profile change is safe: the
  vector exercises one profile, and behavioural assertions for the others live
  in each wrapper's own tests.
- **A change can pass the entire Python suite and still break JVM or .NET**,
  because those suites encode expected conformance outcomes for the shared
  vector's credential set.

Before changing anything the profiles depend on:

1. Grep the requirement id and every field path across all SDK test
   directories to enumerate the consumers, e.g.
   `grep -rn "iso10218-identification\|hardwareRoot.attestation" sdks/ packages/ go-sidecar/ core/`.
2. Apply the change identically in all four implementations.
3. Run `make test-all-sdks`, which runs every suite rather than Python alone.

## Coding Standards

- **Python**: Follow [PEP 8](https://pep8.org/)
- **Type hints**: Use type annotations for function signatures
- **Docstrings**: Use Google-style docstrings
- **Tests**: All new features must include tests
- **Coverage**: Aim for >80% code coverage

### Example Code Style

```python
def verify(
  credential: dict[str, Any] | str,
  public_key: Ed25519PublicKey | str,
) -> tuple[bool, Optional[CredentialPassport]]:
  """
  Verify a v1.0 Vouch Credential (VC + Data Integrity).

  Args:
    credential: A Vouch Credential object or a JSON-encoded string.
    public_key: An Ed25519PublicKey, a Multikey string, or a JWK form.

  Returns:
    Tuple of (is_valid, CredentialPassport or None).
  """
  ...

```

## DCO Sign-Off

All contributions must include a Developer Certificate of Origin (DCO) sign-off.

### What is DCO?

The DCO is a lightweight way to certify that you wrote or have the right to submit your contribution. You do this by adding a `Signed-off-by` line to your commit message.

### How to Sign

Add `-s` flag when committing:

```bash
git commit -s -m "Your commit message"
```

This adds:
```
Signed-off-by: Your Name <your.email@example.com>
```

### Fixing Unsigned Commits

If you forgot to sign:

```bash
git commit --amend -s
git push --force-with-lease
```

## Recognition

All contributors are credited. Each merged contribution gets a signed Vouch Verified Contributor credential, a certificate page and a place on [vouch-protocol.org/contributors](https://vouch-protocol.org/contributors/), all automatically. Authorship of your commits remains yours.

## Questions?

- Open a [Discussion](https://github.com/vouch-protocol/vouch/discussions)
- Join our [Discord](https://discord.gg/mMqx5cG9Y)
- Check the [Documentation](https://github.com/vouch-protocol/vouch#readme)

## Release Process

We follow Semantic Versioning. To create a new release:

1. **Update Version**: Bump version in `pyproject.toml`
2. **Commit**: `git commit -m "chore: bump version to X.Y.Z"`
3. **Tag**: `git tag -a vX.Y.Z -m "Release vX.Y.Z"`
4. **Push**: `git push origin main --tags`
5. **Build & Publish**:
  ```bash
  pip install build twine
  python -m build
  twine upload dist/*
  ```

---

Thank you for contributing to Vouch Protocol! 🙏
