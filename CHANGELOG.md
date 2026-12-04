# Changelog

All notable changes to Vouch Protocol will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `vouch run --grant` adds kernel enforcement from a signed grant. A new Go helper, `vouch-ebpf` (in `ebpf/`, built on `cilium/ebpf`), loads eBPF programs that check every file open, create, remove and rename and every outbound connection of the agent's process tree against the grant's `kernelScope`, refusing anything not listed. The rule set is compiled the same way every time, so anyone holding the grant can recompute its digest, and the helper refuses a rule set whose digest does not match. Single-use rules are spent on first use. A grant chain becomes nested cgroups, each grant may only narrow the one above it, and the kernel checks every level. `--audit FILE` writes each allow and deny decision as a JSON line. With a grant, `vouch run` refuses to start unless the kernel enforces both the file and the connection rules, refuses to run the agent as root or with capabilities, and checks each grant's revocation status (`--kernel-optional`, `--allow-privileged-agent` and `--grant-offline` turn these off and the report says so). The agent may make only TCP, UDP and routing netlink sockets, cannot reach local Unix-socket services or name a Unix socket, cannot listen, cannot signal, trace, read the memory of, take open files from, renice or reschedule processes outside its tree (signal-driven I/O included), changes only its own resource limits, uses no System V IPC, POSIX message queues or kernel keyring, watches only files and folders it may read, and cannot change file flags, add or remove fscrypt keys, or make, snapshot or remove btrfs and bcachefs subvolumes; sockets handed in from outside the tree are judged by the same connection rules, and a socket on standard input or output is refused. A system call filter (x86-64 and 64-bit Arm) refuses signal-driven I/O and stands in for the socket and process rules on kernels without BPF LSM, and the agent always runs with no_new_privs. A grant needs the Landlock fence too, unless `--grant-without-landlock` is passed with `--allow-unfenced`. The helper runs in its own session, ignores signals and is never picked by the out-of-memory killer, the agent's tree has memory and process limits, and if the helper is killed or stops being readable `vouch run` stops the agent at once and records that enforcement ended early. A full audit disk is reported as `auditComplete: false`. Shared vectors are in `test-vectors/kernel-rules`.

- `vouch run --grant` checks every packet the agent's sockets send, on its way out, by destination address and port. Packets to an address or port the grant does not list are refused, so a socket that never passes the connection checks (a ping socket sending to an address it never connected to, or a raw socket where one could be made) is still held to the grant. Packets carrying IPv4 options or IPv6 extension headers, which could route them somewhere other than their destination, and later pieces of fragmented packets are refused too. Dropped packets are written to the audit file. The packet check runs on every kernel, with or without BPF LSM, and the helper loads nothing where it cannot be attached.
- A grant's `kernelScope` takes `icmp` entries (`{"kind": "icmp", "host": "192.0.2.10"}`). ICMP is refused unless the grant has an `icmp` entry for the destination, and ping sockets are refused unless every grant in the chain has one. The shared vectors in `test-vectors/kernel-rules` cover them.
- Signals sent any way (`kill`, `tgkill`, `rt_sigqueueinfo`, `pidfd_send_signal`, to a process group or to every process) to a process outside the agent's tree are refused, and so is tracing it; the same calls work on the agent's own children.

### Changed

- `vouch run` now also installs a small system call filter inside the Landlock fence (x86-64 and 64-bit Arm). It refuses what Landlock does not check: changing a file's owner or extended attributes (and io_uring, which could), making, snapshotting or removing btrfs and bcachefs subvolumes, adding or removing fscrypt keys, changing a file's flags, version number, project id or encryption through a read-only descriptor, `file_setattr()` on Linux 6.17 and newer, System V IPC, POSIX message queues, the kernel keyring, and Unix sockets other than connected pairs, so the agent cannot ask a local service such as `systemd --user` to act outside the fence. `SSH_AUTH_SOCK`, `DBUS_SESSION_BUS_ADDRESS` and `GPG_AGENT_INFO` are removed from the agent's environment; `--allow-local-services` keeps local services open. On Linux 6.12 and newer the fence also keeps signals and abstract Unix sockets inside it. 32-bit programs no longer run inside the fence. When the agent ends, `vouch run` says if it changed the workspace's `.git/config`, `.git/hooks` or `.gitmodules`, and records them as `gitChanged`. The fence report records the filter as `syscallFilter`. `docs/fenced-run.md` now says what the plain fence leaves open: the network, and the mode and times of files the agent can name. When the agent ends, `vouch run` stops every process the agent started that is still running (through a child subreaper), and the agent cannot signal the launcher. The git check also covers the folders `.git` files and `commondir` name, submodule git folders, `core.hooksPath` and included files in the workspace, and repositories nested in it. A socket on the agent's standard streams is refused unless local services are allowed. On machines the system call filter is not written for, `vouch run` stops unless `--allow-local-services` is given. `/etc/passwd`, `/etc/group`, `/etc/os-release` and `/etc/debian_version` are readable inside the fence. The agent never gets the user's terminal: whenever a standard stream is a terminal it gets a pseudo-terminal that `vouch run` owns and closes when the agent ends. Only what draws on the screen reaches the user's terminal: text, colours and styles, cursor movement, erasing and scrolling, the alternate screen, bracketed paste and OSC 8 links to `http` and `https` addresses. Every other escape sequence, string and control character is removed, a sequence too long to read is removed whole, and what the agent left switched on is switched back when it ends.

## [4.0.0] - 2026-12-04

Release 4.0 is a simplification. The protocol is the same, and there are fewer ways to do each thing: one guard engine behind every receiving side, one policy file for every service, one signing sidecar, one key variable, and one package with extras. `import vouch` now gives 42 names and loads in a few milliseconds, and everything else lives at its full module path under `vouch.crypto`, `vouch.did`, `vouch.keys`, `vouch.identity`, `vouch.delegation`, `vouch.status`, `vouch.heartbeat`, `vouch.accountability`, `vouch.profiles`, `vouch.servers`, `vouch.tools` and `vouch.integrations`. This release also carries the hardening of heartbeats, accountability, robotics, media and the guards. Nothing is kept as a shim, so read "Upgrading to 4.0" below before you update. The Python package is 4.0.0, the TypeScript SDK is 5.0.0, and `@vouch-protocol-official/mcp-guard` is 4.0.0 and needs the 5.0 SDK. The Rust crates, `@vouch-protocol-official/core-wasm`, the NuGet and JVM packages and `vouch-mcp-signer` are 4.0.0, the Go sidecar is 0.4.0, and the heartbeat validator image is `ghcr.io/vouch-protocol/heartbeat:4.0.0`.

### Added

#### Guards and the policy file

- One guard engine, `vouch.guard.Guard(policy).check(credential, call)`. It decides every call, and these adapters are thin layers over it: `vouch.guard.require` and `require_all` for plain functions, `vouch.guard.mcp` (`FastMCP`, `guard_server`), `vouch.guard.fastapi` (`RouteGuard`), `vouch.guard.hasura` (`HasuraWebhook`), `vouch.guard.a2a` (`check_agent_card`) and `vouch.guard.openai` (`check_tool_call`). TypeScript gets the same engine in the SDK (`Guard`, `checkRequest`, `requireGuard`, `requireAll`), and `@vouch-protocol-official/mcp-guard` is its adapter for MCP servers.
- One policy file, `vouch-policy.json` (JSON everywhere, YAML also in Python and TypeScript), read by every guard, the MCP signer server, the validator and the sidecar. Its sections are `target`, `trust`, `credential`, `checks`, `rules`, `freshness`, `network`, `heartbeat` and `signing`. A JSON Schema ships in the package and at `schemas/vouch-policy-1.json`.
- Rules take `"*"` DID blocks, `"*"` action and target, and a consequence tier per rule.
- `vouch policy check [file]` prints every problem in a policy, one line each, naming the file and the place in it. A policy that loads gets one line, `the policy loads: <path>`, and `--show` also prints the policy as it was read. `vouch policy init [file]` writes a starter. `vouch trust` and `vouch untrust` write `trust.roots` in `$VOUCH_DIR/policy.json`, the personal policy that only the command-line tools read.
- `vouch.verify(credential, policy=...)` applies a policy's trust, credential, checks and network sections, and `vouch verify --policy` does the same on the command line.
- `VOUCH_KEY` is the one place the environment names a signing key: a key file, `keyring:<did>`, `kms:aws:<key>`, `kms:gcp:<key version>`, the key itself, or `ephemeral` and `ephemeral:<domain>` for a throwaway development key (`vouch sign` says when it signs with one). `VOUCH_KEY_PASSPHRASE` unlocks an encrypted key file.
- `vouch init` also writes the new identity as a key file in `$VOUCH_DIR/keyfiles` and prints its path, so `VOUCH_KEY=<that file>` works straight away. An identity locked with a passphrase gets none.
- `vouch media sign` signs as the saved identity, the way the other commands do. With no identity saved and no `VOUCH_KEY`, it says plainly that it signs with a throwaway identity.
- A removed setting such as `VOUCH_TRUSTED_ROOTS` or `VOUCH_PUBLIC_KEY` stops `vouch verify`, naming what replaces it. A missing extra names the extra to install, such as `pip install "vouch-protocol[media]"` or `"vouch-protocol[yaml]"`.
- `vouch.resolve_did(did)` resolves did:key (offline), did:web and did:webvh.
- `vouch.exceptions` holds `VouchError`, `PolicyError` and `Refused` (a `PermissionError` that carries the decision).
- `vouch.verify`, `Verifier.verify` and `Verifier.check_vouch_credential` accept a credential with no chain from a trusted root only, when the caller names trusted roots (the new reason is `delegation_chain_required`). `Verifier.averify` and `Verifier(...).acheck_vouch_credential` are the async forms.
- With trusted roots set, an agent that acts under a grant from a root is accepted within its grant (`trust.acceptDelegates`, on by default when roots are set).
- A did:webvh section, `vouch init --webvh`, `vouch did-log`, and `vouch verify --did-log` (see "Identity" below).

#### Heartbeats, sessions and authority

- Session chains. Each new session names the one it follows (`predecessor`, `genesis` for the first). A validator keeps a chain per agent, a newer session supersedes the head, and two sessions that follow the same session prove a copied key: the validator freezes that key and shows a proof anyone can check (`vouch.heartbeat.lineage.verify_equivocation_proof`). `--session-lineage` is `off`, `report` (default) or `enforce`.
- An agent keeps its chain on disk with `AgentLineageStore`, and a new agent identity gets its lineage file when it is made, so its first session starts at `genesis` with a known history. `vouch init` and `vouch agent enroll` do this. Running copies of one agent use replica identities (`vouch.delegation.replica`), so each has its own chain under one grant.
- Authority state by reference. A heartbeat signs the digest of the authority state it carries. The validator records the state's digest, epoch, status and issuer in the voucher only from a state it verified under a trusted authority, and verifiers check the attached state themselves. `verify_authority_state` binds a state to its issuer's key (`trusted_authorities=`, `issuer_did=`).
- Validator: a refused heartbeat gets a 4xx answer with the reasons in the body, heartbeats may name their validator in a signed `audience`, `POST /reset` and `reset_session` clear a lapsed or broken session, `POST /authority-state` pushes a state, `GET /equivocations/{did}` and `GET /lineage/{did}` show the chain, and a validator locks its data directory and answers `revoked_not_saved` when a revocation could not be saved. It reads what it accepts from `heartbeat.validator` in the policy.
- Quorum mode: validators run apart under different operators and issue the same voucher, and a verifier counts the signed copies as one quorum (`heartbeat.validator.quorumMembers`, `verify_session_voucher_quorum`, `heartbeat.trustedValidators` and `heartbeat.quorum` for the guard).
- `HeartbeatSession.retry_request()` resends the last heartbeat with a fresh time, so a lost send leaves the canary chain intact. Heartbeats repeat the canary reveals of the beats just before them (`earlier_reveals`, 2 by default), so a validator that missed beats still checks the chain. `HeartbeatScheduler` takes one answer per validator, learns its validator's DID, reports a broken chain (`HeartbeatChainBroken`) or a missed quorum (`HeartbeatQuorumNotMet`), and keeps the latest voucher.
- A guard checks live trust by tier (`freshness`): a session voucher, a trust threshold and authority freshness, with equivocation proofs refusing a copied key on every tier.

#### Identity

- `did:webvh` v1.0 in every language: parse, resolve, verify a log, create a log, pre-rotation, version queries, and a record of the highest version seen per DID so a rolled-back log is refused. `vouch init --webvh DOMAIN` makes an identity with a log, `vouch did-log` writes the `did.jsonl` to host, and `vouch verify cred.json --did-log did.jsonl` checks against a log that is not hosted yet. Shared vectors live in `test-vectors/did-webvh/`.
- One key file format, Multikey: a JSON object with `id` and a `verificationMethod` list of Multikey entries with `secretKeyMultibase`. `vouch keys convert` turns an older key (a JWK, an identity file, a keystore identity, or the old signing daemon's keyring key) into it, once.

#### Signing sidecar

- The sidecar signs under a grant the way the SDK does. `POST /sign` takes the grant, or the grant chain (root first), as `parentCredential` (or `parent_credential`), builds the delegation links itself after the SDK's own check, and refuses anything outside the grant with the SDK's reason. A request with an unknown field is a 400 that names it.
- `vouch.delegation_links`, `delegationLinks` (TypeScript) and `signer.DelegationLinks` (Go) give a keyless agent the same links and checks.
- Desktop options, set in the policy: `signing.consent` (`never`, `first-use`, `always`) asks the person before signing, `network.allowedOrigins` lets listed browser origins call it (every browser request needs the token), and `POST /sign/content` signs a page's content for the browser extension. `--key keyring:<did>` reads a key saved in the operating system's keyring.
- The sidecar also answers `network.allowedHosts`, and reads `VOUCH_SIDECAR_PORT`.
- `vouch sidecar` and the TypeScript launcher (`vouch-sidecar-ts`) find the Go binary and run it with the flags given. `vouch.servers.sidecar.SidecarClient` and the TypeScript `SidecarClient` ask a running sidecar to sign.

#### Media

- C2PA with trust anchors: `MediaVerifier(trust_anchors=...)`, `vouch media verify --c2pa --trust-anchors FILE`, and `vouch media sign --c2pa --save-test-ca FILE` for local testing. Nothing is trusted by default, and a manifest from a certificate that chains to no trusted authority is refused.
- C2PA identity version 2: the identity covers the DID, display name, email, tier, dates, what the image shows, the signing certificate, the title and the claim generator, so an identity copied into another manifest reads as unverified. Results carry `title`, `identity_version` and `unverified_fields`.
- `vouch media verify IMAGE --min-version {3.0,3.1,3.2}` for native records (3.2 accepts only records that cover the whole file).
- `vouch media serve` runs the media server. It reads `VOUCH_MEDIA_HOST`, `VOUCH_MEDIA_PORT` and `VOUCH_MEDIA_TOKEN`, the key from `VOUCH_KEY`, and `network.allowedOrigins` and `network.allowedHosts` from the policy.
- Media signing accepts a PEM certificate chain with text around the certificates in any language.

#### Accountability, profiles and tools

- Accountability: `verify_commitment_reasons` and `verify_attestation_reasons` return the reasons a check fails. Audit trails verify a reopened file and continue from its head, show `signed_head` and `verify_against_head`, and `truncate_torn_tail(path)` removes a partly written last line on request.
- Pacing Profile: `TrustedLog`, `log_evidence`, `scan_evidence`, `proven_positions`, sampled restraint with a verifier seed committed in the log (`new_sample_seed`, `seed_commitment`, `sample_seed_for`), and `RestraintPolicy` limits. Docs: `docs/pacing-profile.md`.
- Budgets: payment checks take `scope=`, credentials list the scopes they grant, and `verify_mandate_within_budget` takes `agent_did=`.
- Robotics: the verifiers share one issuer-binding rule in every language, with shared binding vectors (`test-vectors/robotics/binding_vector.json`, 101 cases) and a trust-policy vector. Python takes pins such as `issuer_did=`, `robot_did=` and `trusted_issuers=`, Rust takes `Keys::Pinned`, Go `PinnedDID`, TypeScript `pinned`. The black box has a format 1.1 with an authenticated header (1.0 still opens). Docs: `docs/robotics.md`.
- Rust core: `decision::fetch_plan` (C ABI `vouch_verify_inputs_needed`, WASM `verifyInputsNeeded`) names what a host must fetch in two phases, documents then status lists, and stops at the first refusal.
- A test revocation registry at `https://revocation.vouch-protocol.com` with ready-made samples, a live API to mint and revoke test credentials, and `examples/04_enterprise/04_revocation_registry.py`. It is a test registry, and its lists cover only test identities.
- MCP signer: every tool that signs checks the policy's rules for the server's own DID, `verify` takes `expected_action`, `expected_target` and `expected_resource`, and the server takes `--policy`, `--allow-caller-time`, `--traceback`, `--aat-chain`, `--aat-holder-key` and `--aat-root-key`. It keeps its last authority epochs in `$VOUCH_DIR/mcp`.
- Framework signers: `SignEachCall` for `langchain-mcp-adapters`, async tools and graph nodes, `on_signed=` hooks and `resource="invoices/{invoice_id}"` templates, all under `vouch.sign_tools` (`vouch.signed` for one function). `vouch.current_credential()` holds the credential right after a tool call.
- The browser extension shows "Unknown signer" for a key you have not trusted and talks to the sidecar at `http://127.0.0.1:8877`.

### Changed

- Every guard applies the same defaults: a credential lives at most 1 hour (`credential.maxLifetime`, at most 12 hours), the action, target and resource are always compared exactly, a credential is accepted once, and rules are always required. A credential is marked used only after every other check passed, in one atomic step, and no refusal uses a credential up.
- One replay store per process by default, shared by every guard, adapter and `vouch.verify`, unless a store is passed. `VOUCH_REPLAY_STORE=redis://...` shares it across replicas, and a store that cannot answer refuses the call.
- HTTP guards read only the `Vouch-Credential` header. The resource is `METHOD <url>` with an upper-case method, and POST, PUT and PATCH bodies (and a DELETE with a body) are bound by default (`POST <url>#sha256:<hex>`; `bind_body=False` gives `METHOD <url>`, see `vouch.guard.http_resource`), a credential over `credential.maxBytes` is a 413, and refusals map to 401, 403 and 503. `vouch.autosign.current_token_header()` returns `Vouch-Credential`.
- Protected MCP servers read the credential from the request's `_meta` under `com.vouch-protocol/credential`, so the model never sees it. The `credential` argument stays as a fallback, and `_meta` wins.
- A trusted root may sign a call itself. `checks.chain: "auto"` with roots set requires a chain except from a root, and `"required"` requires it of a root too.
- A policy that does not load stops the component, with every problem listed. The sidecar refuses to start without rules for its own DID unless `signing.allowAnyAction` is set. The validator's `requireAudience` is on by default.
- Signing refuses a lifetime of zero or less, or one that is not a whole number of seconds, for every signed object in Python and TypeScript. Go refuses a negative lifetime, and zero still means the default. Rust refused it already. A sidecar request with `validSeconds` set to anything but a whole number above zero is a 400, and leaving it out means the default.
- The post-quantum profile is a dual proof: two separate Data Integrity proofs, `eddsa-jcs-2022` and `mldsa44-jcs-2024`, over one credential. The earlier composite proof (`hybrid-eddsa-mldsa44-jcs-2026`) is refused in every language.
- Verifiers check a delegation chain from the trusted root down before they look up the issuer's key, in Python, TypeScript, Go and the Rust core. A credential whose chain and own proof are both broken reports the chain's reason.
- A credential verifier given no key source trusts a did:key issuer only when you pin it or name it in a trusted set (robotics verifiers follow the same rule).
- A handshake trust policy that names a domain trusts that domain only. Name the path to trust a DID under it (`partner.example.com:path`).
- Go: an identity chain's `ClockSkewSeconds` is `*int64` (nil is the 30 second default, `signer.ClockSkew(0)` is exactly zero), and the required action must be named. `EvaluateAuthorityFreshness` takes the status as `*string` and returns an error, Rust returns a `Result`, and TypeScript throws a `RangeError` on an epoch outside 0 to 2^53 - 1.
- The C ABI's black-box head, perception segment and robot credential checks take the moment to check at (`now_iso`, NULL for the host clock), like the Swift binding. .NET, JVM and C++ expose it.
- Robotics in the Rust core takes `now` as a required string, and the wrappers default to the host clock. Robotics JSON inputs over 1 MiB, or with a list over 10,000 items, are refused.
- The Rust core's `verify_with_keys` and `verify_explained` read the same trusted keys as Python (`trustedKeys` is JWK text, and `requireTrustedIssuer` replaces `allowedIssuers`), and a verifier's `now` is truncated to microseconds.
- Heartbeats: a lapsed or broken session is kept until it is reset. A second, different heartbeat for the interval accepted last breaks the chain, an out-of-order heartbeat is refused as `stale_interval_index` only, and quorum members refuse a heartbeat dated more than 2 seconds ahead of their clock or more than 15 seconds before it. A voucher never carries an agent-reported epoch, and a lone `authorityEpoch` counts as no epoch.
- Budgets: amounts are exact decimals above zero, every payment names its currency, `check_and_record` checks and records under one lock, and names with invisible characters are refused. Reputation: `evaluate_reputation(value, policy, subject=...)` judges one subject, and the ledger counts each signed receipt once. Rate limits: the memory limiter is a sliding window, and the Redis limiter denies when Redis cannot be reached.
- Pacing: records are identified by their content, ordering-dependent checks need a trusted log (or `allow_asserted_ordering=True`), and a sampled restraint attestation needs a verifier-supplied seed committed before the period.
- Audit trails read the file again before each append, refuse a file that was cut short, rewritten or forked, and write new files owner-only with a lock.
- Model credentials (`model:safetensors:v2` and MLflow `model:v2`) are bound to the whole file or file tree, and verifying one needs `expected_issuer=`, `public_key=` or trusted roots.
- The MCP signer server takes an issuer's key from the issuer: a did:key carries it, a trusted did:web issuer's comes from its DID document, and its own DID uses its own key.
- `vouch onboard` writes `vouch-policy.json` and starts the sidecar with `--policy`. The generated verifiers read the policy's rules.
- AI-session attribution keys live in `$VOUCH_DIR/attribution`.
- `vouch.protect` and every framework adapter's `protect` are now `sign_tools`, so the sending side has one verb. `vouch.resolve_default_store` is `vouch.open_keystore`.
- Required dependencies are `jwcrypto`, `cryptography`, `httpx` and `pqcrypto`. `python-dateutil` and `pydantic` are no longer required. Console scripts are `vouch` and `vouch-mcp-signer`.

### Removed

- Every module path that moved (see the table in "Upgrading to 4.0"), and 223 names from the top of `vouch`. Each is still reachable at its module path. No shim is left behind, so an old import fails with `ModuleNotFoundError`.
- Python entry points: `require_signed`, `guard_tools`, `guard_mcp`, `CredentialGate`, `GateResult`, `vouch.mcp`, `vouch.gate`, `vouch.mcp_guard`, `vouch.trust_check` (`verify_agent_call`), `vouch.shield`, the FastAPI `VouchGate`, the Hasura `HasuraAuthWebhook`, `verify_tool_call` and `verify_agent_card`.
- TypeScript entry points: `requireSigned`, `guardTools`, `guardMcp`, `ToolGuard`, `GuardConfig`, `protect` in `@vouch-protocol-official/mcp`, and `src/shield.ts`.
- `vouch.async_verifier` (`AsyncVerifier`, `VerificationResult`) and `vouch.seal`.
- The Python sidecar and the TypeScript sidecar server. The Go sidecar is the one sidecar. The signing daemon (`vouch-bridge`, `packages/bridge`) and the `vouch-sdk` package (`packages/sdk-py`) are folded into it.
- The sidecar flags `--allowlist`, `--default-validity`, `--max-validity`, `--hybrid`, `--consent` and `--allow-origin`, and the validator flags `--agent`, `--accept-any-did-key`, `--interval`, `--max-missed`, `--voucher-validity`, `--require-audience`, `--quorum-validator` and `--allowed-host`. Their settings live in the policy file.
- Settings: `VOUCH_TRUSTED_ISSUERS`, `VOUCH_TRUSTED_ROOTS`, `VOUCH_TRUSTED_ROOT`, `VOUCH_RULES`, `VOUCH_TARGET`, `VOUCH_REQUIRE_CHAIN`, `VOUCH_MAX_CREDENTIAL_SECONDS`, `VOUCH_CHECK_REVOCATION`, `VOUCH_AUTHORITY_EPOCH_MAX_STEP`, `VOUCH_MCP_STATE_DIR`, `VOUCH_AAT_CHAIN`, `VOUCH_AAT_HOLDER_KEY`, `VOUCH_AAT_ROOT_KEY`, `VOUCH_PUBLIC_KEY`, `VOUCH_PRIVATE_KEY`, `VOUCH_ED25519_SEED`, `VOUCH_PRIVATE_SEED`, `VOUCH_KEYSTORE`, `VOUCH_SIDECAR_KMS`, `VOUCH_AUTO_IDENTITY`, `VOUCH_AUTO_IDENTITY_DOMAIN`, `VOUCH_KEY_PASSWORD` and the rest listed in the settings table below. A removed name that is still set stops the start, by name, with its replacement.
- The saved trusted-roots list `~/.vouch/trusted_roots`. Library verifiers read only the roots they are given.
- The extras `server`, `enterprise`, `pq` and `udna`, and the console scripts `vouch-mcp` and `vouch-media-bridge`.

### Security-relevant behaviour

- A credential must name exactly the call it is presented for, and it is accepted once. It is used up only after every other check passed.
- With no key source, a did:key issuer is trusted only when the caller pins it or lists it. A credential signed by a freshly made did:key and given no key source is refused.
- Delegation is checked from the trusted root down before an issuer's key is looked up, and a DID that no trusted party named is never fetched.
- A trusted root, a delegation chain and an issuer list are compared exactly. A domain a policy names covers that domain only, and a did:webvh root is the exact DID.
- A credential's lifetime is capped on every guard, and signing refuses a lifetime of zero or less.
- A refusal always carries a fixed reason. The log line shows a digest of the call's arguments, never the arguments.
- A policy file that other users can change is refused, and so are unknown keys, duplicate keys and numbers that are not numbers.
- Removed settings fail loudly. VOUCH_KEY and the replay store address never reach a fenced agent.
- The sidecar signs only what the policy's rules allow for its own DID, refuses a request with a field it does not know, and, when browser origins are allowed, needs its token on every browser request. The consent question names the origin the browser sent.
- A session chain makes a copied key visible: two sessions that follow the same session freeze the key and show a proof anyone can check. Only a key rotation clears the freeze.
- Authority state reaches a verifier only from an authority it trusts. A state that does not verify under that authority's key, or whose digest the voucher does not carry, counts as no state.
- A C2PA manifest is valid only when the reader says Valid or Trusted with no failures, and only certificate authorities you give it are trusted. Only a manifest embedded in the file is read.
- The robotics verifiers share one set of rules for who is trusted, which moment to check at, and what a malformed field means: a malformed field refuses, and never counts as absent.

### Upgrading to 4.0

Update the main package first (`pip install -U vouch-protocol`, then the extras you use), then work through the tables.

#### Install: packages and extras

| Before | Now |
|---|---|
| `vouch-langchain`, `vouch-langgraph`, `vouch-crewai`, `vouch-goose`, `vouch-a2a`, `vouch-openai`, `vouch-mlflow`, `vouch-safetensors` (PyPI) | `pip install "vouch-protocol[langchain]"` (and `langgraph`, `crewai`, `goose`, `a2a`, `openai`, `mlflow`, `safetensors`). Each old package has a last release with no code, and importing it raises an `ImportError` that names the new import path |
| `vouch-mcp` (PyPI), the `vouch-mcp` command | `vouch-mcp-signer`, or `pip install "vouch-protocol[mcp-signer]"`. The command is `vouch-mcp-signer` or `vouch mcp-signer`. `vouch-mcp` is a last release with no code |
| `@vouch-protocol-official/mcp` (npm) | `@vouch-protocol-official/mcp-guard`, with `@vouch-protocol-official/sdk` 5.0 or newer as a normal dependency |
| `vouch-bridge` (`packages/bridge`), `vouch-sdk` (`packages/sdk-py`, `VouchClient`) | The Go sidecar. `vouch sidecar` runs it, and `vouch.servers.sidecar.SidecarClient` asks it to sign |
| `vouch-media-bridge`, `vouch.bridge` | `vouch media serve` (`pip install "vouch-protocol[media-server]"`), `vouch.servers.media` |
| `pip install "vouch-protocol[server]"` | `[fastapi]`, `[hasura]`, `[validator]` or `[media-server]`, by what you run |
| `[enterprise]` | `[redis]` and `[metrics]` |
| `[pq]` | Nothing. The post-quantum profile is in the base package |
| `[udna]` | `[transport]` |
| The Python sidecar (`vouch sidecar` as a Python program), the TypeScript sidecar server | `vouch sidecar` and `vouch-sidecar-ts` start the Go binary: `go install github.com/vouch-protocol/vouch/go-sidecar/cmd/vouch-sidecar@latest`, the container image `ghcr.io/vouch-protocol/sidecar`, or `VOUCH_SIDECAR_BIN` |

Extras now: `mcp`, `fastapi`, `hasura` (guards), `mcp-signer`, `validator`, `sidecar`, `media`, `media-server`, `robotics`, `pacing`, `budgets`, `reasoning`, `reputation`, `reputation-kafka`, `transport`, `langchain`, `langgraph`, `crewai`, `autogen`, `openai`, `a2a`, `goose`, `adk`, `vertex`, `streamlit`, `n8n`, `mlflow`, `safetensors`, `yaml`, `redis`, `metrics`, `tracing`, `aws`, `gcp`, `openvla`, `dev` and `all`.

#### Guards and checks (Python)

| Removed | Use instead |
|---|---|
| `vouch.require_signed`, `vouch.mcp_guard.require_signed` | `vouch.guard.require(guard, action=, resource=)` |
| `vouch.guard_tools` | `vouch.guard.require_all(guard, functions)` |
| `vouch.guard_mcp` | `vouch.guard.mcp.guard_server(server, guard=)` |
| `credential argument` names `vouch_credential`, `PASSPORT_INJECT_ARG`, `inject_passport`, `pass_credential`, `on_reject` | The `credential` keyword, `vouch.guard.current_passport()`, and a refusal always raises `Refused` |
| `vouch.CredentialGate`, `GateResult`, `vouch.gate.*` | `vouch.guard.Guard`, `Decision`. Busy limits and the DID document cache are inside the engine |
| `vouch.mcp.FastMCP`, `MCPServer` | `vouch.guard.mcp.FastMCP`, `MCPServer` (`policy=` or `guard=`) |
| `vouch.mcp.protect` | `vouch.guard.mcp.guard_server` |
| `vouch.mcp.build_guard`, `ToolGuard`, `GuardConfig`, `GuardConfig.from_env` | `Guard(load_policy())` and `vouch.policy.Policy` |
| `vouch.mcp.Refusal`, `VouchMcpConfigError` | `Decision` (`Decision.refusal(name)`), `vouch.exceptions.PolicyError` |
| `vouch.mcp.compute_resource`, `request_meta_credential` | `vouch.guard.call_resource`, `vouch.guard.mcp.request_meta_credential` |
| `vouch.mcp.CREDENTIAL_ARG`, `CREDENTIAL_META_KEY`, `DEFAULT_MAX_CREDENTIAL_SECONDS` | `vouch.guard.CREDENTIAL_ARG`, `CREDENTIAL_META_KEY`, `vouch.policy.DEFAULT_MAX_LIFETIME` |
| `vouch.integrations.fastapi.VouchGate` | `vouch.guard.fastapi.RouteGuard` |
| `HasuraAuthWebhook`, `RoleMappingConfig`, `create_webhook_handler`, `VOUCH_TRUSTED_DIDS` | `vouch.guard.hasura.HasuraWebhook(guard, resource=)`, `RoleMapping`, `create_webhook_app`. Pinned keys are Multikeys in `trust.keys`, and DID revocation is `Guard(..., revocation_registry=)` |
| `vouch.integrations.openai.verify_tool_call` | `vouch.guard.openai.check_tool_call(guard, tool_call, credential)` |
| `vouch.integrations.a2a.verify_agent_card` | `vouch.guard.a2a.check_agent_card(guard, card, single_use=False)` |
| `vouch.trust_check` (`verify_agent_call`, `TrustVerdict`, `DEFAULT_TRUST_THRESHOLDS`) | Guard step 8: `policy.freshness`, `heartbeat.trustedValidators` and `heartbeat.quorum`, and `AuthorityFacts` from an `authority_source` |
| `vouch.shield.Shield`, `ShieldConfig`, `InterceptResult` | `vouch.guard.Guard` |
| `vouch.shield.rules` (`Decision`) | `vouch.policy.rules` (`RuleDecision`) |
| `vouch.shield.trust_registry` | `trust` in the policy. Blocking a DID is revocation |
| `vouch.shield.flight_recorder` | `vouch.accountability.flight_recorder` |
| `AsyncVerifier`, `VerificationResult` | `Verifier.averify(...)` and `Verifier(...).acheck_vouch_credential(...)` |
| `vouch.seal` | `vouch.integrations.streamlit.seal` |
| `vouch.protect`, and each adapter's `protect` | `vouch.sign_tools` (the adapter's `sign_tools`) |
| `vouch.resolve_default_store` | `vouch.open_keystore` |

A guard now needs a policy: `Guard(vouch.load_policy())` reads `./vouch-policy.json` or the file `VOUCH_POLICY` names. `Hasura` and the other adapters take the guard.

#### Guards and checks (TypeScript)

| Removed | Use instead |
|---|---|
| `requireSigned`, `RequireSignedOptions`, `DEFAULT_CREDENTIAL_ARG` | `requireGuard(guard, handler, {action, resource})` |
| `guardTools` | `requireAll(guard, handlers)` |
| `guardMcp` | `guardServer(server, {guard})` from `@vouch-protocol-official/mcp-guard` |
| `src/shield.ts` (`Decision`) | `RuleDecision`, `ANY`, `TIERS`, `loadPolicyRules` in the policy module (`loadRules` and `parseRules` read v2 rules files) |
| `ToolGuard`, `GuardConfig`, `GuardOptions`, `guardConfigFrom`, `checkGuardConfig`, `computeResource`, `loadRulesFromFile`, `VouchMcpConfigError`, `Refusal` | `Guard`, `Policy`, `policyFromObject`, `loadPolicy`, `callResource`, `PolicyError`, `Decision` |
| `protect` in the MCP package | `guardServer` |
| `VouchRefusedError.refusal` | `.decision` and `.tool` |
| `defaultTrustedRoots`, `savedTrustedRoots`, `envTrustedRoots`, `trustedRootsFile`, `TRUSTED_ROOTS_ENV_VAR` | `trust.roots` in the policy |
| `VOUCH_KEYSTORE`, `VOUCH_KEY_PASSWORD` in the keystore | `VOUCH_KEY=ephemeral`, `VOUCH_KEY_PASSPHRASE` |

#### Settings, flags and files

| Removed | Use instead |
|---|---|
| `VOUCH_TRUSTED_ISSUERS`, `VOUCH_TRUSTED_ROOTS`, `VOUCH_TRUSTED_ROOT`, `~/.vouch/trusted_roots` | `trust.issuers`, `trust.roots` (and `--root` or the personal policy for the command line) |
| `VOUCH_RULES`, `rules.yaml` | `rules` in the policy |
| `VOUCH_TARGET` | `target` in the policy |
| `VOUCH_REQUIRE_CHAIN` | `checks.chain` (`"auto"`, `"required"`) |
| `VOUCH_CHECK_REVOCATION` | `checks.revocation` |
| `VOUCH_MAX_CREDENTIAL_SECONDS` | `credential.maxLifetime` (guards), `signing.maxValidity` (signers) |
| `VOUCH_AUTHORITY_EPOCH_MAX_STEP` | `freshness.authorityEpochMaxStep` |
| `VOUCH_MCP_STATE_DIR` | `$VOUCH_DIR/mcp` |
| `VOUCH_MCP_ALLOW_CALLER_TIME`, `VOUCH_MCP_TRACEBACK` | `--allow-caller-time`, `--traceback` |
| `VOUCH_AAT_CHAIN`, `VOUCH_AAT_HOLDER_KEY`, `VOUCH_AAT_ROOT_KEY` | `--aat-chain`, `--aat-holder-key`, `--aat-root-key` |
| `VOUCH_PUBLIC_KEY` (`vouch verify`) | `--key`, or `trust.keys` |
| `VOUCH_PRIVATE_KEY`, `VOUCH_ED25519_SEED`, `VOUCH_PRIVATE_SEED` | `VOUCH_KEY` |
| `VOUCH_KEYSTORE` | `VOUCH_KEY=keyring:<did>`, or leave `VOUCH_KEY` unset to use `$VOUCH_DIR/keys` |
| `VOUCH_SIDECAR_KMS` | `VOUCH_KEY=kms:aws:<key>` or `kms:gcp:<key version>`. The sidecar's `--kms aws:<key>` flag is kept, and does the same as `--key kms:aws:<key>` |
| `VOUCH_AUTO_IDENTITY`, `VOUCH_AUTO_IDENTITY_DOMAIN` | `VOUCH_KEY=ephemeral` or `ephemeral:<domain>` (explicit, no longer a silent fallback) |
| `VOUCH_KEY_PASSWORD` | `VOUCH_KEY_PASSPHRASE` |
| `VOUCH_SIDECAR_DEFAULT_VALIDITY`, `VOUCH_SIDECAR_MAX_VALIDITY`, `--default-validity`, `--max-validity` | `signing.defaultValidity`, `signing.maxValidity` |
| `VOUCH_CONSENT_MODE`, `--consent` | `signing.consent` |
| `--hybrid` | `signing.hybrid` |
| `--allow-origin` | `network.allowedOrigins` |
| `--allowlist`, `vouch-allowlist.json` | `rules` in the policy (`vouch onboard` writes them) |
| `VOUCH_VALIDATOR_AGENTS`, `--agent` | `heartbeat.validator.agents` |
| `VOUCH_VALIDATOR_ACCEPT_ANY_DID_KEY`, `--accept-any-did-key` | `heartbeat.validator.acceptAnyDidKey` |
| `--interval`, `--max-missed`, `--voucher-validity` | `heartbeat.validator.interval`, `maxMissed`, `voucherValidity` |
| `VOUCH_VALIDATOR_REQUIRE_AUDIENCE`, `--require-audience` | `heartbeat.validator.requireAudience` (on by default) |
| `VOUCH_VALIDATOR_QUORUM`, `--quorum-validator` | `heartbeat.validator.quorumMembers` (every member, this validator included) |
| `VOUCH_VALIDATOR_ALLOWED_HOSTS`, `--allowed-host` | `network.allowedHosts` |
| `VOUCH_VALIDATOR_TRUSTED_AUTHORITIES`, `VOUCH_VALIDATOR_SESSION_LINEAGE` | `--trusted-authority`, `--session-lineage` |
| `VOUCH_DISPLAY_NAME`, `VOUCH_EMAIL` (`vouch media sign`) | `--name`, `--email` |
| `VOUCH_MEDIA_BRIDGE_HOST`, `_PORT`, `_SECRET` and `VOUCH_BRIDGE_SECRET` | `VOUCH_MEDIA_HOST`, `VOUCH_MEDIA_PORT`, `VOUCH_MEDIA_TOKEN` |
| `VOUCH_MEDIA_BRIDGE_KEYS_FILE`, `_DEFAULT_DID`, `_DEFAULT_DISPLAY_NAME` | `VOUCH_KEY` and `VOUCH_DID` (one identity), a display name per request |
| `VOUCH_MEDIA_BRIDGE_MAX_BODY_BYTES`, `_TRUST_ANCHORS`, `_TOKEN_FILE` | `--max-body-bytes`, `--trust-anchors`, and `$VOUCH_DIR/media-token` |
| `VOUCH_BRIDGE_TOKEN`, `VOUCH_BRIDGE_ALLOWED_ORIGINS`, `VOUCH_BRIDGE_PORT` | `VOUCH_SIDECAR_TOKEN`, `network.allowedOrigins`, `VOUCH_SIDECAR_PORT` |
| `VOUCH_SHORTLINK_DOMAIN`, `VOUCH_VERIFY_DOMAIN`, `VOUCH_VERIFY_PATH`, `VOUCH_API_DOMAIN` | Constants |
| `VOUCH_ATTRIBUTION_KEY_DIR` | `$VOUCH_DIR/attribution`. Keys left in `~/.vouch/attribution-keys` are no longer read |
| `examples/*/vouch-policy.yaml`, `rules.yaml` | `vouch-policy.json` |

What the environment still names: `VOUCH_POLICY`, `VOUCH_KEY`, `VOUCH_KEY_PASSPHRASE`, `VOUCH_DID`, `VOUCH_DIR`, `VOUCH_REPLAY_STORE`, `VOUCH_SIDECAR_HOST`, `VOUCH_SIDECAR_PORT`, `VOUCH_SIDECAR_TOKEN`, `VOUCH_MCP_TRANSPORT`, `VOUCH_MCP_HOST`, `VOUCH_MCP_PORT`, `VOUCH_VALIDATOR_HOST`, `VOUCH_VALIDATOR_PORT`, `VOUCH_VALIDATOR_REVOKE_TOKEN`, `VOUCH_VALIDATOR_DATA_DIR`, `VOUCH_MEDIA_HOST`, `VOUCH_MEDIA_PORT`, `VOUCH_MEDIA_TOKEN`, `VOUCH_ATTRIBUTION_SESSION` and `VOUCH_AI_MODEL`.

To move a key file: `vouch keys convert <file> --out <new file>`, or `--from-keystore <did>`, `--from-keyring <did>`, `--from-bridge-keyring` with `--to-keyring`. The sidecar's `--key <file>` reads only the Multikey key file, and `--key` wins over `VOUCH_KEY`.

#### Where each module is now

| Old | New |
|---|---|
| `vouch.jcs`, `multikey`, `data_integrity`, `data_integrity_hybrid`, `ed25519_check`, `mldsa_check`, `merkle` | `vouch.crypto.<same>` |
| `vouch.did_web`, `did_webvh`, `transport.did_key` | `vouch.did.web`, `vouch.did.webvh`, `vouch.did.key` |
| `vouch.ssrf`, `status_list_fetcher` | `vouch.net.ssrf`, `vouch.net.fetch` |
| `vouch.keystore`, `kms`, `keyfile`, `key_source` | `vouch.keys.store`, `vouch.keys.kms`, `vouch.keys.keyfile`, `vouch.keys.source` |
| `vouch.root_of_trust`, `recovery`, `fleet`, `threshold` | `vouch.identity.<same>` |
| `vouch.vc` | `vouch.credential` |
| `vouch.nonce`, `nesting` | `vouch.replay`, `vouch._limits` |
| `vouch.grant_chain`, `attenuation`, `replica` | `vouch.delegation.grants`, `vouch.delegation.attenuation`, `vouch.delegation.replica` |
| `vouch.status_list`, `revocation`, `authority_state` | `vouch.status.list`, `vouch.status.registry`, `vouch.status.authority` |
| `vouch.heartbeat` (the module) | `vouch.heartbeat.session`, `.scheduler`, `.validator` |
| `vouch.trust_entropy` | `vouch.heartbeat.trust` (decay, thresholds), `vouch.heartbeat.voucher` (voucher and quorum checks) |
| `vouch.canary`, `quorum`, `lineage` | `vouch.heartbeat.canary`, `.quorum`, `.lineage` |
| `vouch.behavioral_attestation`, `liveness_conformance`, `intent_recheck` | `vouch.heartbeat.behavioral`, `.conformance`, `.intent` |
| `vouch.accountability` (the module) | `vouch.accountability.outcomes` |
| `vouch.audit_trail`, `transparency`, `flight_recorder` | `vouch.accountability.<same>` |
| `vouch.robotics`, `pacing` | `vouch.profiles.robotics`, `vouch.profiles.pacing` |
| `vouch.budget` | `vouch.profiles.budgets` |
| `vouch.reputation`, `reputation_aggregate`, `_disputes`, `_ledger`, `_policy`, `_portability` | `vouch.profiles.reputation.engine`, `.aggregate`, `.disputes`, `.ledger`, `.policy`, `.portability` |
| `vouch.grade`, `receipts`, `auditor` | `vouch.profiles.reputation.<same>` |
| `vouch.media`, `audio`, `attribution`, `attribution_cli`, `provenance`, `config` | `vouch.profiles.media`, `.audio`, `.attribution`, `.attribution_cli`, `.provenance`, `.config` |
| `vouch.transport` | `vouch.profiles.transport` |
| `vouch.reasoning`, `deliberation`, `caveats` | `vouch.profiles.reasoning`, `.deliberation`, `.caveats` |
| `vouch.bridge` | `vouch.servers.media` |
| `vouch.validator_server`, `validator_flags` | `vouch.servers.validator.server`, `.flags` |
| `vouch.integrations.mcp` and `.server` | `vouch.servers.mcp_signer` |
| `vouch.fence`, `scan`, `trifecta`, `tool_registry`, `proof_of_integration`, `onboard`, `conformance`, `cache`, `ratelimit`, `metrics` | `vouch.tools.<same>` |
| `vouch.verification`, `registry` | `vouch.tools.git_verify`, `vouch.tools.key_registry` |
| `vouch.cli` | `vouch.cli` (a package, and `python -m vouch.cli` works) |
| `vouch.integrations.claude-code` (data folder) | `vouch.integrations.claude_code` |

#### Names no longer at the top of `vouch`

`import vouch` gives exactly these 42 names: `__version__`, `Agent`, `KeyPair`, `generate_identity`, `KeyStore`, `open_keystore`, `resolve_did`, `Signer`, `sign`, `sign_intent`, `signed`, `sign_tools`, `current_credential`, `Verifier`, `verify`, `Passport`, `VerifyOutcome`, `delegate`, `grant_chain`, `grant_digest`, `StatusList`, `build_status_list_credential`, `verify_status`, `RevocationRegistry`, `Guard`, `Call`, `Decision`, `Policy`, `load_policy`, `HeartbeatSession`, `HeartbeatScheduler`, `HeartbeatValidator`, `verify_session_voucher`, `evaluate_trust`, `AuditTrail`, `commit_outcome`, `verify_commitment`, `attest_outcome`, `verify_attestation`, `VouchError`, `VerificationError` and `PolicyError`. Every other name that used to be there is imported from its module:

| Import from | Names |
|---|---|
| `vouch.accountability.outcomes` | `AccountabilityError`, `OUTCOME_COMMITMENT_TYPE`, `PRECEDENCE_EXISTENCE`, `PRECEDENCE_PRE_OUTCOME`, `accountability_pointer`, `claims_precedence`, `commitment_digest`, `timestamp_anchor` |
| `vouch.accountability.transparency` | `SIGNED_TREE_HEAD_TYPE`, `TransparencyError`, `TransparencyLog`, `check_consistency`, `check_inclusion`, `consistency_proof`, `entry_digest`, `inclusion_proof`, `merkle_tree_hash`, `sign_tree_head`, `verify_consistency`, `verify_tree_head` |
| `vouch.autosign` | `SigningRefusedError`, `current_token_header`, `resolve_signer` |
| `vouch.credential` | `Credential` |
| `vouch.crypto.merkle` | `verify_inclusion` |
| `vouch.delegation.grants` | `GrantDigestError`, `delegation_links` |
| `vouch.exceptions` | `Refused` |
| `vouch.heartbeat.conformance` | `CONFORMANCE_RECEIPT_TYPE`, `LivenessError`, `build_conformance_receipt`, `consumable_trust`, `last_conformant`, `revocation_entry`, `should_revoke`, `verify_conformance_receipt` |
| `vouch.identity.fleet` | `DeviceRegistry`, `FleetResult`, `enroll_device`, `verify_delegated_chain` |
| `vouch.identity.recovery` | `combine_shares`, `recover_identity`, `split_identity`, `split_secret` |
| `vouch.identity.root_of_trust` | `IdentityChainResult`, `build_agent_identity`, `build_identity_bundle`, `build_recognized_issuer`, `build_root_of_trust`, `generate_did_key_identity`, `verify_bundle`, `verify_identity_chain` |
| `vouch.identity.threshold` | `GenerateKeyResult`, `GroupPublicKey`, `KeyShare`, `ThresholdError`, `ThresholdSigner` |
| `vouch.keys.kms` | `AWSKMSProvider`, `AzureKeyVaultProvider`, `CloudKMSProvider`, `GCPKMSProvider`, `KeyConfig`, `RotatingKeyProvider` |
| `vouch.keys.store` | `EncryptedFileKeyStore`, `KeyringKeyStore`, `MemoryKeyStore` (and `open_keystore`, which replaces `resolve_default_store`) |
| `vouch.net.fetch` | `StatusListFetchError`, `StatusListFetcher` |
| `vouch.profiles.media.audio` | `AudioSigner`, `SignedAudioResult` |
| `vouch.profiles.media.provenance` | `PROVENANCE_TYPE`, `ProvenanceError`, `check_replay`, `context_root`, `output_digest`, `sign_inference_provenance`, `verify_context`, `verify_inference_provenance`, `weights_hash` |
| `vouch.profiles.reasoning` | `LocalEscrow`, `REASONED_ACTION_TYPE`, `ReasonedActionError`, `artifact_digest`, `build_escrow_receipt`, `build_justification`, `check_reasoned_action`, `evidence_anchor`, `justification_digest`, `sign_reasoned_action`, `verify_escrow_receipt`, `verify_justification`, `verify_reasoned_action` |
| `vouch.profiles.reasoning.caveats` | `CAPABILITY_TYPE`, `CaveatError`, `allowlist`, `build_capability`, `caveat`, `chain_caveats`, `evaluate_caveat`, `flag_true`, `incident_gate`, `rate_limit`, `running_total_ceiling`, `time_window`, `value_ceiling`, `verify_capability` |
| `vouch.profiles.reasoning.deliberation` | `CLASS_IRREVERSIBLE_DESTRUCTIVE`, `CLASS_IRREVERSIBLE_EXTERNAL`, `CLASS_IRREVERSIBLE_FINANCIAL`, `CLASS_REVERSIBLE`, `CLASS_REVERSIBLE_COSTLY`, `DeliberationError`, `EXECUTE_TYPE`, `INTENT_TYPE`, `VETO_TYPE`, `check_execution`, `commit_intent`, `execute`, `verify_execution`, `verify_intent`, `veto_intent` |
| `vouch.profiles.reputation.aggregate` | `AGGREGATION_VERSION`, `aggregate`, `aggregate_receipts` |
| `vouch.profiles.reputation.auditor` | `Auditor` |
| `vouch.profiles.reputation.disputes` | `DISPUTE_RESOLUTION_TYPE`, `DISPUTE_TYPE`, `build_dispute`, `build_dispute_resolution`, `verify_dispute`, `verify_dispute_resolution` |
| `vouch.profiles.reputation.engine` | `KafkaReputationConsumer`, `KafkaReputationStore`, `MemoryReputationStore`, `RedisReputationStore`, `ReputationEngine`, `ReputationEvent`, `ReputationScore` |
| `vouch.profiles.reputation.ledger` | `LedgerError`, `REPUTATION_CREDENTIAL_TYPE`, `ReputationLedger`, `build_reputation_credential`, `verify_reputation_credential` |
| `vouch.profiles.reputation.policy` | `ReputationDecision`, `ReputationPolicy`, `evaluate_reputation`, `policy_for_stakes`, `reputation_pointer` |
| `vouch.profiles.reputation.portability` | `REPUTATION_PROOF_TYPE`, `build_reputation_proof`, `verify_reputation_proof` |
| `vouch.profiles.reputation.receipts` | `OUTCOME_ATTESTATION_TYPE`, `ReceiptError`, `Signal`, `build_penalty_receipt`, `build_state_receipt`, `normalize_receipt`, `receipt_subject`, `verify_penalty_receipt`, `verify_state_receipt` |
| `vouch.replay` | `MemoryNonceTracker`, `NonceTrackerInterface`, `RedisNonceTracker` |
| `vouch.status.authority` | `AUTHORITY_FRESHNESS_POLICY`, `AUTHORITY_STATE_TYPE`, `AuthorityFreshnessVerdict`, `AuthorityStateError`, `AuthorityStatePassport`, `DEFAULT_COSIGN_MAX_AGE_SECONDS`, `FreshnessRule`, `LIVE_COSIGN_TYPE`, `LiveCosignResult`, `STATUS_ACTIVE`, `STATUS_EXPOSURE_BREACHED`, `STATUS_INCIDENT`, `VALID_AUTHORITY_STATUSES`, `build_authority_state`, `build_live_authority_cosign`, `cosign_signing_input`, `evaluate_authority_freshness`, `read_authority_epoch`, `sign_authority_state`, `verify_authority_state`, `verify_live_authority_cosign` |
| `vouch.status.list` | `CONSEQUENCE_CRITICAL`, `CONSEQUENCE_ROUTINE`, `CONSEQUENCE_SENSITIVE`, `DEFAULT_STALENESS_BUDGETS`, `FilesystemStatusListStore`, `FreshnessVerdict`, `STATUS_REVOKED`, `STATUS_SUSPENDED`, `StatusListError`, `build_status_list_entry`, `evaluate_freshness` |
| `vouch.status.registry` | `MemoryRevocationStore`, `RedisRevocationStore`, `RevocationRecord` |
| `vouch.tools.cache` | `CacheInterface`, `MemoryCache`, `RedisCache`, `TieredCache` |
| `vouch.tools.key_registry` | `AgentInfo`, `KeyRegistry`, `get_registry` |
| `vouch.tools.metrics` | `VouchMetrics`, `get_metrics` |
| `vouch.tools.proof_of_integration` | `CHALLENGE_TYPE`, `ProofOfIntegrationError`, `RESPONSE_TYPE`, `answer_integration_challenge`, `build_integration_challenge`, `proof_of_integration_block`, `verify_integration_response` |
| `vouch.tools.ratelimit` | `CompositeRateLimiter`, `MemoryRateLimiter`, `RateLimitResult`, `RedisRateLimiter` |
| `vouch.verifier` | `DelegationLink` |

#### Behaviour you may notice

- A `vouch-policy.json` is required by every guard, the MCP signer, the validator and the sidecar. `vouch policy init` writes one, and `vouch policy check` finds its problems. `vouch onboard` writes the sidecar's rules for you.
- A guard accepts each credential once and caps its lifetime at 1 hour. Clients sign a new credential per call and keep `validSeconds` at or below the cap.
- A call that carries its credential in a body field named `vouch_credential`, or an HTTP call that used `Vouch-Token`, sends it as the `credential` keyword, in `_meta`, or in the `Vouch-Credential` header instead. POST, PUT and PATCH credentials bind the body (and a DELETE with a body), so sign for `vouch.guard.http_resource(method, url, body)`.
- With trusted roots set, every credential must come from a root or carry a delegation chain from one. A credential that signs for itself under no chain is refused.
- Signers: pass a lifetime that is a whole number of seconds above zero.
- The MCP extras (`mcp`, `mcp-signer`, `goose`) install the 1.x line of the MCP SDK, which needs Python 3.10. On Python 3.9 the `media` extra installs without C2PA, since current C2PA releases need Python 3.10 too.
- The sidecar's `--hybrid` no longer adds a post-quantum key to an older identity. Run `vouch init --did <did> --add-post-quantum-key`, then set `signing.hybrid`.
- A sidecar caller that sent `delegationChain` sends the grant as `parentCredential` instead. Hand-built links are never signed as sent.
- Robotics: pass a key map, a trusted set or a pin to every verifier (a bare key still works for the did:key it encodes). Give chain verifiers their origin, `expected_robot` to lease checks, `seen_nonces` to `authorize_access`, `hello` to `verify_accept` and `accept` to `verify_confirm`, and `task_id` to custody chains.
- Heartbeats, pacing, budgets and reputation: see "Changed". The calls that gained required arguments are `BudgetVerifier(credential, public_key=, agent_did=)`, `evaluate_reputation(..., subject=)`, `TrustedLog(public_key, log_id)`, `check_ordering(..., policy_history=, log_entries=, operator_public_keys=)` and `verify_restraint(..., sample_seed=, log=, log_entries=, device_public_keys=)`. A lapsed session is cleared with `reset_session` or `POST /reset`, and every member of a heartbeat quorum should be upgraded together.
- Go: pass `signer.ClockSkew(n)` for a skew, name `RequiredAction`, and handle the error `EvaluateAuthorityFreshness` returns. C callers pass `now_iso` (or NULL) to the three black-box and robot credential checks. Rust callers handle the `Result` and pass `now` to the robotics verifiers.
- Models and media: sign model files, MLflow models and native media again with this release. Earlier credentials are refused with a reason that says so, or verify with a warning (native records in format 3.0).
- `did:webvh`: a `did:webvh` issuer that could not be resolved before now resolves wherever DID resolution is on. The Go verifier fetches no log unless you pass `WithDIDLogFetcher`.
- Install `@vouch-protocol-official/mcp-guard` with `@vouch-protocol-official/sdk` 5.0 or newer.

## [3.3.0] - 2026-12-01

This release makes the first run work as the docs describe, with nothing hosted. It ships as
`vouch-protocol` 3.3.0 and `vouch-mcp` 3.3.0 on PyPI, `@vouch-protocol-official/sdk` 4.3.0 on npm,
and the Go sidecar 0.3.0. The upgrade notes are under "Upgrading" below.

### Added

- `vouch whoami` prints the DID of the saved identity on one line, ready to hand to
  `vouch delegate --to` on another machine. `vouch whoami --did <DID>` checks that identity is
  saved and prints it.
- `vouch did-document` prints the DID document a did:web identity hosts at
  `https://<domain>/.well-known/did.json`, or writes it with `--out did.json`. It lists the
  Ed25519 signing key, and `--post-quantum` adds the post-quantum key for an identity that
  signs with both proofs.
- `vouch.autosign.identity_problem()` returns the reason `protect()` and `autosign()` could not
  find an identity to sign as (none saved: "no identity is saved: run `vouch init`", several
  saved and none named, a locked identity with no passphrase set, a damaged identity file, a
  did:key in `VOUCH_DID` that is not the key in `VOUCH_PRIVATE_KEY`), or `None` when an
  identity was found.
- `vouch onboard --post-quantum` lists the identity's post-quantum key (`#key-2`) in the
  `did.json` it writes, the sidecar commands it prints then carry `--hybrid`, and the
  verifier it generates (Python, TypeScript or Go) carries the same ML-DSA-44 public key and
  checks both proofs.
- `CredentialGate` and `VouchGate` take `mldsa44_keys={did: ML-DSA-44 public key}` for
  issuers that sign with both proofs. A credential from a listed issuer must carry the
  post-quantum proof, and it is checked with that key.
- `examples/run_all.sh` runs every Python example with a time limit and a temporary home
  folder, and `.github/workflows/examples.yml` runs it in CI. The few examples that need a
  server or network are skipped by name, each with its reason, and still checked for syntax.
  An example that stops only because an optional module is not installed is reported as
  skipped with the module's name; `VOUCH_EXAMPLES_STRICT=1` (set in CI) counts it as a failure.

### Changed

- TypeScript SDK: post-quantum support is included. `@noble/post-quantum` is now a regular
  dependency, so hybrid credentials sign and verify with no extra install, and a chain
  whose issuer publishes an ML-DSA-44 key verifies out of the box.
- `vouch init` without `--domain` makes a did:key identity, its DID made from the key the
  same way `vouch.Agent()` makes it. The DID carries its own public key, so what it signs
  verifies offline with nothing hosted, and a fresh `vouch init` goes straight on to
  `vouch sign`, `vouch delegate`, `vouch verify` and the sidecar. Running it again keeps the
  saved identity. `vouch init --domain example.org` makes `did:web:example.org` as before,
  and now says where its DID document is served and how to make it.
- `vouch init --add-post-quantum-key` with no `--did` adds the key to the only saved identity.
- `vouch.Agent()` with a password (or `VOUCH_KEY_PASSWORD`) saves its identity to the
  encrypted file store in `~/.vouch/keys` when the OS keyring is not usable, as its docstring
  describes, so the CLI and the sidecars find it.
- `vouch verify` reads the key of a did:web identity saved in your local keystore, for the
  credential's issuer and for the issuers of its grants, and says so: "Key from your local
  keystore for <DID>; other machines resolve it from <URL>". When no key can be found, the
  refusal names the DID and the fix: host the DID document (`vouch did-document`), use a
  did:key identity, or pass `--key`. A grant chain that ends at a root you have not trusted
  names that root: run `vouch trust <root DID>`.
- The untrusted-root refusal of `vouch.verify` and the TypeScript `verify` names the chain's
  root DID: "the chain's starting point is not trusted: run `vouch trust <root DID>`", with
  "(it is not one of the trusted roots)" added when trusted roots were given. The reason codes
  are unchanged, and `untrusted_root_reason()` / `untrustedRootReason()` build the text.
- `vouch init --env` prints the saved identity's key as environment variables, creating and
  saving an identity first when there is none. It never makes a second key for a DID.
- `vouch sign` and `vouch delegate` warn when the key from the environment or `--key` differs
  from the key saved for the same DID.
- With several saved identities, every command (CLI, `protect()`, `autosign()` and the
  sidecars) asks for `--did` or `VOUCH_DID` and lists the identities, with no menu and no
  traceback. `VOUCH_KEY_PASSPHRASE` and `VOUCH_KEY_PASSWORD` are both read everywhere, and
  `VOUCH_KEY_PASSPHRASE` wins when both are set.
- The Go and TypeScript sidecars read `VOUCH_DID` to name the saved identity (and the DID of
  `VOUCH_ED25519_SEED`) when `--did` is not given, as the Python sidecar does. `VOUCH_PRIVATE_KEY`
  is read by the Python sidecar only, and the other two refuse it with a message that says what
  to use instead.
- `vouch init --domain` checks the domain the way `vouch trust` does (a lower-case host, with
  optional path segments, no scheme and no `did:`) and says what is wrong. A port is written the
  did:web way: `--domain agent.example.org:8443` makes `did:web:agent.example.org%3A8443`, the
  DID `vouch trust agent.example.org:8443` saves. `localhost` (and any `*.localhost` name) is
  refused, since verifiers elsewhere cannot fetch its DID document.
- `protect()` and `autosign()` sign nothing and log the reason when the saved identity is
  ambiguous, locked or damaged. `current_credential()` is `None` after a call that could not
  be signed.
- The MCP `sign` tool, when a call is refused for lack of rules, answers with a `fix` that
  names `VOUCH_RULES` and gives a minimal JSON rules file. A YAML rules file without PyYAML
  says "YAML rules need PyYAML: pip install pyyaml". A rules file with no rules for the server's
  DID gives a `fix` that names that DID and the entry to add.
- `vouch onboard` writes a `did.json` that lists the Ed25519 key (`#key-1`) only, and its
  sidecar commands match. The post-quantum key (`#key-2`) is listed with `--post-quantum`.
- `Signer` and `Signer.from_backend`, `resolve_signer()` (and so `protect()`), `vouch sign` and
  `vouch delegate` refuse a did:key DID with a key that is not the one it names, and say which
  did:key the key has: "<DID> is the did:key of a different key; this key's did:key is <DID>".
  `resolve_signer()` then signs nothing and never falls back to a saved identity.
- `vouch init` prints a `protect()` example that runs as printed. With several identities saved,
  it names the new one with `--did` in the commands it suggests, and says to set `VOUCH_DID` for
  `protect()`.
- `generate_identity()` with no domain returns a did:key identity.
- `trust_check` reads the key of a did:key issuer from the DID, offline, as `vouch.verify` does.
- `vouch git init` says commits show Verified on GitHub once the signing key is uploaded there.

### Upgrading

- `vouch init` without `--domain` now makes a did:key identity. Pass `--domain example.org`
  for a did:web identity. Identities already saved keep their DIDs.
- `vouch onboard` lists the post-quantum key (`#key-2`) in `did.json` only with
  `--post-quantum`. Add the flag to keep listing it, and start the sidecar with `--hybrid`
  (the printed command has it).
- `protect()` and `autosign()` sign nothing when the saved identity is ambiguous (several
  saved and `VOUCH_DID` unset) or locked (no `VOUCH_KEY_PASSPHRASE`). Set `VOUCH_DID` or the
  passphrase, and check `vouch.autosign.identity_problem()` to see why a call went unsigned.
- `generate_identity()` with no domain returns a did:key identity. Pass the domain to get a
  did:web identity as before.
- A `Signer` for a did:key DID needs that DID's own key. Code that built one with another key
  gets a `ValueError`; to make a forged credential for a test, sign with the other key's own DID
  and edit the result.
- `REASON_UNTRUSTED_START` and `REASON_START_NOT_LISTED` (Python and TypeScript) read
  "<root DID>" where a refusal names the chain's root. Compare against
  `untrusted_root_reason(root, roots_given=...)` (`untrustedRootReason(root, rootsGiven)` in
  TypeScript), or check that the reason starts with "the chain's starting point is not trusted".

## [3.2.0] - 2026-11-30

This release makes delegation chains flat. It ships as `vouch-protocol` 3.2.0 and `vouch-mcp` 3.2.0
on PyPI, `@vouch-protocol-official/sdk` 4.2.0 and `@vouch-protocol-official/core-wasm` 3.2.0 on npm,
`vouch-core` and `vouch-core-uniffi` 3.2.0 on crates.io, and the .NET package `VouchProtocol.Core`
3.2.0. The upgrade notes are under "Upgrading" below.

### Added

- Flat delegation chains. A grant made by a delegatee names its parent by a SHA-256
  digest (`credentialSubject.parentGrantDigest`) instead of copying the chain above it,
  and the delegatee receives the grant chain, a list of grants with the root first. A
  credential's chain grows by one grant per step, and every grant is tied to its exact
  parent. Chains built the older nested way keep verifying, and each embedded chain
  agrees with the credential's own chain. A grant that does not match its parent is
  refused with `delegation_parent_mismatch`.
  - Python: `vouch.grant_digest`, `vouch.grant_chain`, `Agent.delegate(..., parent_credential=)`,
    and `parent_credential=` on sign (a grant or a grant chain). The verification passport
    carries `parent_grant_digest` for a sub-grant.
  - CLI: `vouch delegate --to DID --action A --resource R [--target T] [--parent FILE]
    [--valid-for D] [--out FILE]` and `vouch sign --json INTENT --parent FILE`. `vouch verify`
    on a sub-grant prints "This is a sub-grant: verify it with its grant chain." and returns
    `parent_grant_digest`.
  - TypeScript: `grantDigest`, `grantChain`, and `parentCredential` (a grant or an array).
    The passport carries `parentGrantDigest` for a sub-grant.
  - Go: `GrantDigest`, `GrantChain` and `SignOptions.ParentChain`. The passport carries
    `ParentGrantDigest` for a sub-grant.
  - MCP: the `delegate` tool takes an optional `parent` and returns the grant chain to hand on.
  - Rust core: `vouch_core::grant_chain` (`grant_digest`, `grant_chain`, `parent_grants`,
    `chain_binding_problem`, `presented_chain_problem`). The core's chain check applies the
    binding rule before any key is looked up, so every binding that verifies through the
    core gets it.
  - C ABI: `vouch_grant_digest`, `vouch_presented_chain_problem`, `vouch_verify_delegated_chain`
    and `vouch_fleet_revocation_candidates` (C and C++: `grant_digest` and
    `presented_chain_problem` in `vouch.hpp`).
  - WASM: `grantDigest`. UniFFI: `grant_digest`, `presented_chain_problem`,
    `verify_delegated_chain` and `fleet_revocation_candidates`.
  - .NET, JVM and Swift: `Vouch.GrantDigest` / `Vouch.grantDigest` and
    `PresentedChainProblem` / `presentedChainProblem`. Their fleet verifiers now run the
    core's check, so a fleet gives the same answer in every language.
  - Fleet chains (credentials presented one by one, root first): each credential is checked
    against its neighbour before any credential is verified. Every entry must be a JSON
    object. The first credential carries no `parentGrantDigest` and no non-empty
    `delegationChain`, and each later one carries the digest of the one before it (or, in
    the older nested form, ends its chain with the credential before it). A mismatch is
    refused as `credential {i}: delegation_parent_mismatch`, and a binding field of the
    wrong type as `credential {i}: malformed_delegation`. Python, TypeScript, Go and the
    .NET, JVM and Swift fleet verifiers apply it.
  - A credential's own binding fields are checked wherever it is verified: a
    `parentGrantDigest` that is not a string, a `delegationChain` that is not a list, or a
    digest together with a non-empty `delegationChain` is `malformed_delegation`.
  - Shared vectors: `test-vectors/delegation-chain/flat.json`.

### Changed

- Go: `VerifyDelegatedChain` checks each credential's status list by default, the way the
  Python fleet does. Give it the lists with `StatusFetcher`, or turn the check off with
  `WithoutStatusCheck`. With neither, a credential that carries `credentialStatus` is refused.
- Every fleet verifier reads an issuer given as an object by its `id`, and the first entry of
  an issuer list.
- Python: `Credential.delegation_chain` and `trifecta.capabilities_from_credential` read each
  link's values from its signed grant, so a link's `intent` is the grant's own intent.
  `Credential.verify` takes `trusted_roots`.

### Upgrading

- Delegation chains are flat. A grant handed on alone as a sub-grant is refused at
  signing ("this grant names a parent grant; pass the whole grant chain"). Pass the
  grant chain, a list of grants with the root first: `parent_credential=chain` in
  Python, `parentCredential: chain` in TypeScript, `SignOptions.ParentChain` in Go.
  `vouch delegate --parent chain.json --out sub-chain.json` writes one. A single root
  grant, and chains built the older nested way, still work as before.
- Verifying nested chains. A chain built the older nested way verifies when each grant's
  embedded chain matches the links before it in the credential. Verifiers read
  both forms with no change. Upgrade signers and verifiers together: a sub-grant made
  by a newer signer carries `parentGrantDigest`, which the newer verifiers read.
- Fleets. Credentials presented one by one, root first, are checked for their
  `parentGrantDigest` or embedded chain before any credential is verified (see Added). A fleet
  that presents sub-grants passes them in order, each right after the credential it was
  made under.

## [3.1.0] - 2026-11-30

This release makes verification stricter and the same in every language. It ships as
`vouch-protocol` 3.1.0 and `vouch-mcp` 3.1.0 on PyPI, `@vouch-protocol-official/sdk` 4.1.0,
`@vouch-protocol-official/core-wasm` 3.1.0 and `@vouch-protocol-official/mcp` 3.1.0 on npm,
`vouch-core` and `vouch-core-uniffi` 3.1.0 on crates.io, and the .NET package
`VouchProtocol.Core` 3.1.0. The C library and the Swift package follow in a later build.
Before this, on npm, the SDK 4.0.0 and core-wasm 3.0.1 carried the keystore, recovery,
sidecar and canonical-form changes below for TypeScript and the browser. The upgrade notes
are under "Upgrading" below.

### Changed

- Verification is stricter by default, the same way in Python, TypeScript, Go and
  the Rust core (with its WASM, C, .NET, JVM and Swift bindings):
  - A verifier never reports a credential valid without checking its proof.
    Called without a key, it finds the issuer's key itself (a did:key directly, a
    did:web through its DID document), and otherwise refuses: "no key to check the
    signature with". `Verifier.check_structure_only` (TypeScript
    `Verifier.checkStructureOnly`) checks only shape and dates, and never says who
    made a credential. Python's answer carries `.reason`.
  - Every proof, each member of a proof set included, must be made for
    `assertionMethod` by a verification method of the issuer's DID. For a did:web
    issuer, the DID document's `id` and the method's `controller` must be that DID
    and the method must be listed under `assertionMethod`. The key used is the one
    the proof names.
  - Python and TypeScript check `credentialStatus` by default. The status list
    must be signed by the credential's issuer, be current and follow the strict
    BitstringStatusList profile, or the credential is refused with
    `status_unavailable`; a set bit refuses it with `revoked` or `suspended`.
    `check_status=False` (`checkStatus: false`) turns the check off. Delegation
    grants that carry `credentialStatus` are checked the same way.
  - A credential that carries a delegation chain needs the chain's trusted
    starting points: `vouch trust yourcompany.com` once, then `vouch verify
    credential.json`; or `vouch.verify(credential, trusted_roots=["yourcompany.com"])`,
    TypeScript `{ trustedRoots: ["yourcompany.com"] }`, Go
    `signer.VerifyWith(cred, signer.WithTrustedRoots("yourcompany.com"))`, and
    `VOUCH_TRUSTED_ROOTS` for services. A bare domain means its did:web. With none,
    the credential is refused: "the chain's starting point is not trusted: run
    `vouch trust yourcompany.com`".
  - There is no fixed depth limit on delegation chains. An encoded chain larger
    than 1 MiB is refused before any signature is checked
    (`verifier_budget_exceeded`).
  - Narrowing is checked on every dimension the same way: a dimension written as
    `null` or with the wrong type is refused, a malformed parent bound refuses the
    step, a child resource with a `.` or `..` segment, a backslash, `%2F`, `%5C` or
    a control character is refused, and a rate can never allow a burst the parent
    forbids (`cl <= pl` and `cl * ceil(pw / cw) <= pl`). The verified passport's
    chain links come from the signed grants.
  - `vouchVersion` must be present and supported, `intent.resource` must be a
    non-empty string, and both validity bounds must be present, in order.
  - Every protocol time follows one strict grammar (`vouch.timefmt`), a `now`
    without a time zone is refused, and the clock skew must be 0 to 120 seconds.
  - Ed25519 is checked strictly: a public key or signature `R` that is not
    canonical or has small order is refused. Base58 input longer than 8,192
    characters, private-key codecs as public keys and wrong key lengths are
    refused, and a `proofValue` must decode to exactly 64 bytes (Ed25519, `z`) or
    2,420 bytes (ML-DSA-44, `u`, canonical base64url without padding).
  - A credential must carry its post-quantum proof when the caller supplies the
    issuer's ML-DSA-44 key (that key applies to the credential itself) or
    requires the post-quantum profile, or when the issuer's DID document
    publishes an ML-DSA-44 key; a classical proof alone is then refused. A
    delegation grant needs its post-quantum proof when the post-quantum profile
    is required or the grant issuer's own ML-DSA-44 key is known. The earlier
    composite `hybrid-eddsa-mldsa44-jcs-2026` proof still verifies with the
    ML-DSA-44 key.
- Replay protection is on by default. Vouch Protocol remembers every short-lived credential it accepts until it expires, so it can never be used twice. If you run more than one server, give them one shared store. Python's
  `Verifier`, `AsyncVerifier` and `vouch.verify`, the TypeScript `Verifier` and
  `verify()`, and Go's `VerifyWith` keep an in-memory store holding up to
  1,000,000 live credentials, and a second presentation is refused with "this
  credential was already used" (Go returns `ErrCredentialAlreadyUsed`). Share
  one store across servers with `replay_store=RedisNonceTracker(...)`
  (TypeScript `replayStore`, Go `WithReplayStore`), or turn it off for one check
  with `replay_store=False` (`replayStore: false`, `WithoutReplayStore()`).
  `AsyncVerifier` takes its store when it is made, not per call:
  `AsyncVerifier(nonce_tracker=RedisNonceTracker(...))`, or `nonce_tracker=False`
  to turn it off. Single
  use covers credentials valid for 12 hours or less, which is every action
  credential; a longer-lived one, such as a badge or a certificate, is meant to
  be shown many times and is neither refused nor remembered
  (`max_replay_window=`, TypeScript `maxReplayWindowSeconds`, moves that line). A credential is remembered under the SHA-256 of its
  issuer, a zero byte and the SHA-256 of its proof value, until `validUntil`
  plus the skew. The `vouch.nonce` stores record it in one `check_and_mark` step
  (Redis `SET NX EX`), refuse when the store cannot answer, and refuse new
  entries rather than forget live ones when full. The Rust core keeps no state.
- DID revocation fails closed: `RevocationRegistry.is_revoked` raises
  `RevocationUnavailable` when its store or a published list cannot answer, a
  failure is never cached, and `verify_agent_call_async` and the validator
  service refuse with `revocation_unavailable`.
- At the high and critical tiers, the intent recheck needs a seal witnessed by an
  escrow receipt that names the agent. The seal time is the receipt's
  `depositedAt`, which must come after the last heartbeat and no later than the
  action, and the action's time must be the verifier's own, give or take the
  skew. `verify_intent_freshness` takes `now=` and `clock_skew_seconds=`.
  Liveness-conformance trust counts only receipts that verify with
  `prober_public_key` and name the `holder`, and both are required.
- ML-DSA-44 keys use the registered multicodec `mldsa-44-pub` (`0x1210`) and
  `mldsa-44-priv` (`0x1317`) in every language, so an ML-DSA-44 Multikey starts
  with `z4sd`. Saved identity files written with the earlier code keep loading
  and are written with the new one. The published DID documents and the shared
  vectors carry the new code.
- The MCP guard and the `check_revocation` tool check that the issuer is trusted
  before fetching anything, and verify the status list the issuer signed;
  refusals use fixed words. `check_intent_freshness` verifies the reasoned
  action's signature before it judges the seal.
- The Hasura webhook resolves the issuer's key or refuses, takes roles only from
  verified data, refuses when its stores fail, and marks replays in one step. The
  safetensors, MLflow and A2A verify helpers need a key or resolve the issuer's.
  Git commit verification trusts git's own answer and requires the `Vouch-DID`
  trailer to be the did:key of the key that signed the commit, so the trailer
  binds to the signing key itself. `vouch git init` writes that full did:key
  trailer; an older short `did:vouch:` trailer is reported as legacy, never as
  verified.
- Conformance: the L1 replay check presents one credential twice to a
  verifier. The hosted worker ties every answer to its session: its replay
  check presents six credentials, valid and invalid, in a sequence of nine and
  takes the answer as `{ "accepted": [...] }`. A conformance credential proves
  that the named implementation answered every challenge correctly in that
  session; the repository and commit it names are as the client reported them.
  `python -m vouch.conformance` runs from an installed package.
- The TypeScript verifier reports a refused grant with `delegation_<reason>`
  codes (`delegation_revoked`, `delegation_suspended`,
  `delegation_status_unavailable`), spends at most 20 seconds fetching in one
  verification (`maxFetchMs`), and fetches only from public addresses: private,
  loopback and link-local addresses and `localhost` are refused.
- A status list entry with a `statusSize` other than 1 is refused.
- Go's `WithKeyResolver` resolves the credential's own issuer as well as grant
  issuers.
- UniFFI's `VerifyResult` gains `chainValid` and `chainReason`. Swift's
  `Vouch.verify(trustedRoots:)` defaults to `nil` instead of `[]`. WASM takes the
  clock skew only as a whole number from 0 to 120 and booleans only as real
  booleans.
- Recovery shares carry the whole identity. `split_identity` (and
  `splitIdentity`, `signer.SplitBackup`, `recovery_split_identity` and
  `recovery_split_identity_keys` in the Rust core and its C, C++, .NET, Java and
  Swift wrappers) now write `vouch-recovery-2:` shares with a check value. They
  hold the Ed25519 key and, when given (a `KeyPair` or identity, `SplitBackup`,
  `recovery_split_identity_keys`), the DID and the ML-DSA-44 key in `#key-2`.
  Too few shares, a damaged share, a share at index 0 or shares from two
  backups give an error. Shares from earlier releases still recover when you
  pass the DID, because they do not hold it. Earlier releases cannot read the
  new shares, so recover them with this release or a later one. `vouch-recovery-2:`
  shares made without a DID, with none from the caller, name the identity by
  its did:key.
- Identity files are read by the same rules in Python, Go and TypeScript:
  `encrypted` must be true or false, the stated public key must match the
  private key, the file must be a regular UTF-8 file of at most 1 MiB, and its
  scrypt settings must be well formed and within limits. The file must be
  strict JSON: no repeated member names, no NaN or Infinity (in the file or in
  its key texts), no number longer than 4300 digits, and no nesting deeper than
  64 levels, which is checked first. A file that breaks a rule is reported as
  damaged, with the reason ("it is nested too deeply (more than 64 levels)",
  "it holds a number that is too long").
- Making and reading recovery shares needs no post-quantum library. The
  ML-DSA-44 key check recomputes the public key from the private key (FIPS
  204) the same way in Python, TypeScript, Go and the Rust core. Signing with
  ML-DSA-44 in Python still uses `pqcrypto`.
- The Rust core and everything built on it (WASM, Swift, Kotlin, C, C++, .NET
  and Java) refuse to sign with an ML-DSA-44 key pair whose public key does not
  match its private key: "the ML-DSA-44 public key does not match its private key".
- The TypeScript keystore reads and writes the identity file `vouch init` writes,
  and never replaces a saved identity. Files in its earlier layout still open,
  and `EncryptedFileKeyStore.migrate(did)` moves one to the new layout. Saving an
  identity that is already saved changes nothing, and `Agent.create` keeps an
  identity already saved for its domain. `getPublicKey` answers for the current
  layout only.
- The Python, Go and TypeScript sidecars give the same answer to the same
  signing request. All three refuse, with a 400 answer, a request that holds a
  number beyond plus or minus 9007199254740991 (2^53-1), text that is not valid
  Unicode, objects or lists nested more than 64 levels deep, or an object that
  repeats a member name, so every sidecar signs exactly what was sent. The
  nesting depth is checked first, and after that the first problem in the body
  decides the answer. They serve only their exact paths (`//sign` gets 404,
  with no redirect). A request sends one Host header and at most one
  Content-Type, Content-Length and Authorization header, and sends its body
  with a Content-Length header. A body sent with Transfer-Encoding is refused,
  and so is a body shorter than its Content-Length. A Content-Length above the
  1 MiB limit gets 413 before anything is read.
  All three sign `credentialStatus` on `/sign/hybrid`,
  and all three answer a missing post-quantum key with 409 and the same
  advice: run `vouch init --did <did> --add-post-quantum-key`.
- The `aws` extra installs boto3 and the `gcp` extra google-cloud-kms; the
  `azure` extra is gone, because Azure Key Vault has no Ed25519 keys.
- `vouch grade`, the Agent Trust Index, and the web grader report the extra
  signals from evidence that checks out. Post-quantum counts a well-formed
  ML-DSA-44 key in `assertionMethod`; revocation counts a `BitstringStatusList`
  service whose list is issued by the same DID, current, decodable, and signed
  by an `assertionMethod` key; the agent card is `verified` when its
  `vouchCredential` verifies against the domain's DID document, `declared` when
  it only names a DID. Each signal carries its reason, in the text output and in
  `--json` (`signals.reasons`), and JSON adds `card_identity`. The score is
  unchanged. The shared vector `test-vectors/grade` pins the signals and reasons
  for Python and the web grader.

### Added

- `vouch trust <domain or DID>`, `vouch untrust` and `vouch verify --trust`: name
  the trusted starting points for delegation chains. The list lives in
  `~/.vouch/trusted_roots` (one per line, readable only by you), and
  `VOUCH_TRUSTED_ROOTS` overrides it for services.
- `vouch.timefmt` (the one protocol-time parser), `Verifier.check_structure_only`,
  and `vouch.status_list.check_credential_status`, the full status check.
- `Signer.sign_status_list(status_list)` signs a status list as the issuer, ready
  to publish (`post_quantum=True` for a proof set; for a did:key issuer, use it
  only when its credentials carry both proofs, or classical-only credentials
  read `status_unavailable`).
- Rust core and bindings: `verify_with_roots`, `verify_with_keys` and
  `check_credential_status` (C `vouch_verify_with_roots`, `vouch_verify_with_keys`,
  `vouch_check_credential_status`; WASM `verifyWithRoots`, `verifyWithKeys`,
  `checkCredentialStatus`). Go: `signer.VerifyWith` with options
  (`WithTrustedRoots`, `WithPublicKey`, `WithKeyResolver`, `WithReplayStore`,
  `WithStatusFetcher`, ...) and `signer.CheckCredentialStatus`.
- The replay key in every language, for verifiers that keep their own store:
  Python `vouch.nonce.replay_key`, C `vouch_replay_key`, WASM `replayKey`, the
  UniFFI, Kotlin, Swift, .NET and Java bindings (`replayKey` / `ReplayKey`),
  TypeScript `replayKey` and Go `signer.ReplayKey`. The Rust core keeps no
  replay state itself.
- Shared vectors that every language runs: `test-vectors/time`,
  `test-vectors/ed25519-strict`, `test-vectors/proof-set` (the two-proof
  post-quantum form), `test-vectors/data-integrity-eddsa-jcs-2022`, the
  BitstringStatusList strict profile, and more delegation cases (including the
  1 MiB size guard).
- Cloud keys: `AWSKMSProvider` and `GCPKMSProvider` sign with Ed25519 keys held
  by AWS KMS or Google Cloud KMS, and `RotatingKeyProvider(backend=...)` picks
  one by name. The Python and Go sidecars take `--kms aws:<key>` or
  `--kms gcp:<key version>`. Every signature the service returns is checked
  against the key's public half before it is used.
- The Go sidecar opens passphrase-locked identities from the keystore, with
  `VOUCH_KEY_PASSPHRASE` or a prompt on the terminal.
- `vouch validator` runs a heartbeat validator as a service, and the image
  `ghcr.io/vouch-protocol/heartbeat` packages it. The `vouch onboard` heartbeat
  manifest is a Kubernetes StatefulSet with one validator per pod.
- The TypeScript sidecar matches the Python sidecar: loopback by default, a
  token for wider hosts, the saved identity, caller-chosen validity with a
  default and a ceiling, the allow-list, `/sign/hybrid` with the saved
  post-quantum key, and the DID document endpoints.
- `vouch run -- <command>` and `vouch.fence`: start an agent inside a
  file-access fence on Linux. The kernel (Landlock) limits the agent, and every
  process it starts, to its workspace, the system runtime folders, and the paths
  you list. The Vouch Protocol key store always stays outside, secret-bearing
  `VOUCH_*` variables are removed from the agent's environment, and `--report`
  writes a JSON record of the fence that was applied. No administrator rights
  and no new dependencies. See `docs/fenced-run.md`.
- `vouch.ssrf.fetch_json` and `fetch_bytes`: https-only fetches pinned to the
  validated public address, with every redirect re-checked and limits on size
  and total time. The grader uses them for every document it fetches.

### Fixed

- RFC 8785 canonical form in every language: Python and Go write every number
  as ECMAScript does (`1e-7`, `1e+21`, `10000000000000000`), TypeScript writes
  large whole numbers the same way, the Rust core reads every decimal number
  exactly, and Go orders members by UTF-16 code units and writes U+2028 and
  U+2029 as themselves, so a credential canonicalizes the same in every
  language. `test-vectors/jcs` pins the cases.

### Upgrading

- Python 3.1.0 verification:
  - `vouch.verify` and `Verifier.verify` without a key resolve the issuer or
    refuse. For a did:web issuer checked offline, pass `public_key=`.
  - A credential with `credentialStatus` is refused when its status list cannot
    be fetched or checked. Publish a list signed by the credential's issuer, or
    pass `check_status=False`.
  - A credential that carries a delegation chain needs trusted roots: run
    `vouch trust yourcompany.com` once, pass `trusted_roots=`, or set
    `VOUCH_TRUSTED_ROOTS`.
  - `now` must carry a time zone, `clock_skew_seconds` must be 0 to 120, and
    protocol times must follow the strict grammar.
  - Replay protection is on: code that verifies the same credential twice in
    one flow reuses one verifier, or passes `replay_store=False` to the inner
    check. Several servers share one store
    (`replay_store=RedisNonceTracker(redis.Redis.from_url(...))`). A custom
    store implements `check_and_mark` (and
    `check_and_mark_sync` for the synchronous verifier).
  - Treat `RevocationUnavailable` from `RevocationRegistry.is_revoked` as a
    refusal.
  - `verify_intent_freshness` needs an escrow receipt at tiers 3 and 4: pass
    `escrow_public_key=`. The liveness-conformance functions need
    `prober_public_key=` and `holder=`.
  - A DID document that publishes an ML-DSA-44 key with the earlier code should
    publish it again with `0x1210` (a Multikey starting `z4sd`).
- TypeScript SDK 4.1.0: the same verification changes
  (the no-key refusal, status on by default, trusted roots for chains, strict
  times). The full status check is exported as `verifyCredentialStatus`, with
  `STATUS_RESULT_*` for its answers.
- Go: `signer.VerifyWith(cred, signer.WithTrustedRoots("yourcompany.com"))` is
  the one-call verifier. `VerifyIntentFreshness` now takes the escrow's public
  key, the verifier's time and the clock skew. Status checking runs with
  `WithStatusFetcher` or `CheckCredentialStatus`, and did:web keys come from
  `WithPublicKey` or `WithKeyResolver`.
- Rust core, C ABI, WASM and UniFFI: `verify` refuses a credential that carries
  a delegation chain, because it names no trusted roots; use `verify_with_roots`.
  `verify_with_keys` takes the ML-DSA-44 key for a proof set or the earlier
  composite proof. A verifier built on the core calls `check_credential_status`
  for a credential that carries `credentialStatus`.
- Conformance clients answer the worker's `nonce_replay` challenge as
  `{ "accepted": [...] }`.
- Git: re-run `vouch git init` once, so new commits carry the full did:key
  trailer. Older `did:vouch:` trailers are reported as legacy; the new trailer
  binds to the signing key itself.
- The sidecar image is `ghcr.io/vouch-protocol/sidecar:0.2.0`.
- `AzureKeyVaultProvider` and `RotatingKeyProvider(backend="azure-kv")` raise
  `KMSError`, because Azure Key Vault has no Ed25519 keys.
- `AWSKMSProvider` takes its region from the key ARN, `AWS_REGION` or the AWS
  config file, instead of defaulting to us-east-1.
- Recovery shares from before the `vouch-recovery-2:` format need the DID:
  `recover_identity(shares, did=...)`.
- `--key` follows symlinks, so a key file mounted from a Kubernetes Secret
  works. The file it points to must still be a regular file of at most 1 MiB.
- The Python sidecar gives a client 5 seconds to send its headers and 15
  seconds for the whole request, and serves at most 64 connections at once;
  more get 503.
- The TypeScript package (it was 3.0.0):
  - Keystore files: `EncryptedFileKeyStore` writes the same identity files as
    the Python CLI, and 3.0.0 cannot read them. Files from 3.0.0 still load,
    and `migrate(did)` converts one once. The TypeScript sidecar refuses them
    and says to run `migrate`.
  - Saving: `save` never writes over a saved file. A different identity under
    an existing name throws `IdentityExistsError`, and saving the same one
    again does nothing. `Agent.create` with persistence loads the identity
    already saved for its DID, and asks a custom store's `list()` first.
  - Key files: `--key` is resolved by the operating system's realpath, with a
    trailing slash dropped. base64url values take no padding or only the
    padding their length needs, and `load` hands on `"d"` without padding.
  - Errors carry Python's texts: `IdentityNotFoundError`, `IdentityLockedError`,
    `WrongPasswordError` (also for a password given for an identity that is not
    locked) and `IdentityDamagedError`. `MemoryKeyStore.load` throws
    `IdentityNotFoundError`.
  - Store methods: `identities()`, `getPublicKey()`, `isLocked()`,
    `ensurePostQuantumKey()` and `migrate()` are new, and `filename()` is
    public. `StoredIdentity` gains `additionalKeys` and `otherKeys`. `delete`
    removes a damaged file under the name, refuses a folder or a readable file
    that names another DID, and keeps a file it cannot read.
  - Sidecar requests: it signs intents only, so `/sign` and
    `createSidecarServer` no longer take `credential`, `validFrom` or
    `created`. It adds `/sign/hybrid`, `/did`, `/pubkey` and
    `/.well-known/did.json`. The validity comes from `validSeconds`: 300
    seconds when it is left out, and at most `--max-validity` (3600 seconds by
    default). It needs `Content-Type: application/json` (only spaces and tabs
    are trimmed from it) and answers errors as text. It refuses a body shorter
    than its Content-Length and HTTP versions other than 1.0 and 1.1, answers
    HEAD with the headers only, and refuses an allow-list whose issuer is not a
    string.
  - Sidecar start: it takes `VOUCH_ED25519_SEED` in hex only, and needs a saved
    identity or a key, in place of making a temporary one. It listens on
    127.0.0.1, and there it answers only requests whose Host names a local
    host; to listen on another address, pass `--host` and set
    `VOUCH_SIDECAR_TOKEN`. `/health` reports mode `"standard"`, and an unknown
    flag exits with code 2.
  - Recovery: `splitIdentity` writes `vouch-recovery-2:` shares.
    `recoverIdentity` takes 3.0.0 shares only with `opts.did`, and gives the
    did:key for new shares made without a DID. `combineShares` refuses a share
    at index 0.
  - JCS: whole-number doubles at or above 2^53 are written with ECMAScript's
    shortest digits (`1.8017545327810408e16` is `18017545327810410`), which
    changes the signed bytes of credentials holding such numbers. Bigints are
    accepted. `canonicalize` throws `RangeError` for text with a lone surrogate
    and for a bigint too large for a double, so `verifyProof` and the other
    proof verifiers throw it for such a credential instead of verifying it
    (`Verifier.verify` reports it as not valid).

## [3.0.0] - 2026-11-10

This release makes verification stricter by default across the SDKs. Each item
under Changed lists what to do when upgrading.

### Changed

- Delegation chains are verified end to end. Each link carries the signed grant
  it came from (`parentCredential`), and `vouch.verify` checks every grant's
  signature, that each grant names the next delegate, that every grant is
  current, and that no step is broader than the one before it on action,
  target, resource, time, rate, or policy. `Signer.sign(parent_credential=...)`
  issues a child only for the delegate the grant names and only within the
  grant. Upgrading: issue grants with the delegatee's DID
  (`vouch.delegate(..., to=did)`), keep each child's action and target inside
  the grant's set, re-issue delegated credentials with this release, and pass
  `trusted_roots=` or `key_resolver=` to resolve grantors that are not
  `did:key`. The TypeScript SDK, the Go sidecar, and the Rust core apply the
  same rules, pinned by the shared vector `test-vectors/delegation-chain`.
- Numeric policy limits narrow by name: a `max*` limit can only be lowered and a
  `min*` limit can only be raised by a sub-delegation, and other numeric limits
  are carried unchanged. `policy.maxSpend` caps the `amount` of every action
  under the grant. A dimension a link leaves out is inherited from its parent,
  so a later link is held to it. All SDKs apply these rules identically.
- `verify_agent_call` verifies the SessionVoucher's proof, validity window, and
  subject before it uses the voucher's trust value, and evaluates the
  credential and the voucher at the same `at_time`. Upgrading: pass the issuing
  validator's key as `voucher_public_key=`. When no `trust_threshold` is given,
  the threshold follows the consequence tier: 0.5 routine, 0.75 sensitive, 0.9
  critical. The vouch-mcp `check_trust` tool applies the same voucher checks.
- Heartbeat requests are signed by the agent and carry the leaf hashes of the
  actions they commit to. The validator checks the signature, the request
  time, and the action Merkle root before it renews a SessionVoucher, and a
  session that misses more than the configured number of intervals lapses
  until it is reset. Upgrading: create sessions with
  `HeartbeatSession(subject_did=..., signer=...)`, and give the validator a
  `key_resolver=` for subjects that are not `did:key`.
- Merkle trees promote an unpaired node to the next level unchanged, following
  the RFC 6962 tree shape, so a list of leaves and the same list with its last
  leaf repeated have different roots.
- Capability links carry a validity window, and a child link is kept inside its
  parent's. `verify_capability` checks that each link was issued by the
  delegatee its parent names, that its attenuation stays within its parent's,
  and that it is current, and it accepts a `revoked=` oracle for link ids and
  DIDs.
- The reference validator server accepts revocation only from an authorized
  caller: configure `revoke_token` (sent as a bearer token) or a
  `revoke_authorizer`. With neither, revocation over HTTP is off.

### Added

- `vouch.verify` verifies post-quantum credentials. Pass the issuer's ML-DSA-44
  key as `mldsa44_public_key=`, or publish it in the issuer's DID document, and
  both the Ed25519 and the ML-DSA-44 proof must verify. Without an ML-DSA-44
  key, verification raises `MissingMLDSA44KeyError` with a clear message. The
  TypeScript `Verifier.verify` accepts `mldsa44PublicKey` the same way.
- SessionVouchers issued by a validator quorum carry the authority epoch of the
  heartbeat they renew.
- `vouch.verifier.verify_delegation_chain`, `vouch.vc.sign_session_voucher`,
  `vouch.trust_entropy.verify_session_voucher`, and
  `vouch.merkle.root_from_leaf_hashes`.
- `examples/ccg_demo/`: three offline demos of delegation that only narrows,
  trust that decays until renewed, and heartbeat renewal.

## [2.2.1] - 2026-09-08

### Fixed

- `vouch.mcp` works against both lines of the MCP Python SDK. It imported only
  `FastMCP`, which mcp 2.x renamed to `MCPServer`, so a fresh
  `pip install 'vouch-protocol[mcp]'` that resolved to mcp 2.x could not import
  it at all. The base class is now chosen from whichever SDK is installed, and
  `vouch.mcp.MCPServer` is exported alongside `vouch.mcp.FastMCP` as the name
  the newer SDK uses. Both refer to the same protected server.
- `@vouch-protocol-official/mcp` exposes `package.json` through its exports map,
  so tooling that reads the package version at runtime no longer fails with
  `ERR_PACKAGE_PATH_NOT_EXPORTED`. Published as npm 2.2.1.

## [2.2.0] - 2026-09-08

### BREAKING

- Vouch Shield's capability-level rules are removed. `check_permission`,
  `Capabilities`, `PermissionManager`, `TOOL_REQUIREMENTS`, and the
  `vouch/shield/permissions.py` module are gone, replaced by rules that match
  an action, a target, and a resource. Rules files must be rewritten in the new
  format; see `docs/design/shield-v2-and-protected-mcp.md` for the schema and a
  worked example.

### Added

- `@vouch-protocol-official/mcp`, the TypeScript counterpart of
  `vouch.mcp.FastMCP`. `McpServer` is a drop-in replacement for the MCP SDK's
  own, in which every registered tool is protected by default: a call must
  arrive with a Vouch Credential that verifies, comes from a trusted issuer,
  authorises that exact call, and passes Shield, before the tool body runs. A
  tool opts out with `unprotected: true`, and a server missing `VOUCH_RULES` or
  `VOUCH_TRUSTED_ISSUERS` refuses to start. `examples/mcp_server_ts/` is a
  working filesystem server built on it.
- Vouch Shield rules in the TypeScript SDK: `RuleSet`, `loadRules`,
  `parseRules`, and the normalisation and glob primitives, with reason strings
  identical to the Python reference.
- `test-vectors/shield/`, 77 shared decision vectors that both the Python and
  TypeScript implementations run, covering glob depth, normalisation,
  traversal, unusable resources, exact matching, and every load failure.

- `vouch.mcp.FastMCP`, a drop-in replacement for the MCP SDK's `FastMCP` in
  which every registered tool is protected by default. Changing one import makes
  a server refuse to run any tool unless the call arrives with a Vouch
  Credential that verifies, comes from a trusted issuer, authorises that exact
  call, and passes Shield. A tool opts out with `@mcp.tool(unprotected=True)`,
  which warns at registration and on every call. By default a credential
  authorises one call with one set of arguments; `@mcp.tool(resource=...)`
  loosens that to a chosen value when a coarser policy unit such as a path or a
  table name is wanted. A server missing `VOUCH_RULES` or
  `VOUCH_TRUSTED_ISSUERS` refuses to start rather than starting unprotected.
  `vouch.mcp.protect(server)` applies the same checks to a low-level `Server`.
- `docs/Vouch-MCP-Demo-Guide.md`, a four-scene walkthrough whose commands are
  the ones that actually run, and `docs/design/shield-v2-and-protected-mcp.md`,
  the rule schema with the glob and normalisation rules written out.
- `examples/mcp_server/`, a Vouch-protected MCP server over the filesystem, and
  `examples/mcp_server_sqlite/`, the same one-line integration where the
  resource is a table name rather than a path.

### Changed

- The AAT interop adapter maps a leaf's path constraints onto Shield resource
  globs, so Shield refuses an out-of-scope path itself rather than leaving every
  argument decision to the token's own evaluator. The two glob languages differ,
  so patterns are translated rather than copied, and a test asserts the derived
  Shield rule is never wider than the constraint it came from. Constraint forms
  Shield cannot express fall back to the evaluator, and both must allow.
- The `vouch-mcp` server consults Shield before it signs. An intent your rules
  forbid never becomes a credential; the caller gets a structured refusal
  instead, so a denied action is distinguishable from a signing error. Its
  `check_action` tool now takes an action, a target, a resource, and a DID, and
  reports the reason behind its decision. Rules come from `VOUCH_RULES`.
- Vouch Shield rules now match `action`, `target`, and `resource`, the same
  three fields a credential binds in `credentialSubject.intent`, so the policy
  asks the question the evidence answers. `Shield.check(did, action, target,
  resource)` returns a decision carrying a stable reason string you can log and
  alert on. Rules load from YAML or JSON. In a resource pattern, `*` matches
  exactly one path segment and `**` matches any number, and resources are
  normalised before matching, so a path that climbs above its root is refused
  rather than resolved. Anything that does not match a rule is denied, and so
  is a missing or malformed rules file.

### Removed

- The AAT interop adapter's dependence on the removed capability model. It now
  derives Shield rules directly, so nothing in it refers to capability levels.

### Fixed

- `Shield.intercept` called a `Verifier.check_vouch` method that does not exist,
  so signature-checked interception always raised. It now calls
  `check_vouch_credential`.
- `vouch.threshold` raised `AttributeError` instead of `ThresholdError` when the
  native library was present but too old to export a symbol it binds, which
  aborted test collection rather than skipping cleanly. A stale library is now
  detected, reported by name, and skipped in favour of a usable one.
- The trust registry no longer assumes a preset event loop, so it works once
  anything in the process has used `asyncio.run()`, and it leaves the loop as it
  found it.
- The Shield demo signed intents missing `target` and `resource`, so it raised on
  its first credential. It now runs end to end.
- The TypeScript SDK's `Verifier.checkVouchCredential` now resolves a `did:key`
  issuer offline, as the Python reference and this SDK's own `verify()` already
  did. It previously accepted only issuers pinned as trusted roots, so a
  self-certifying `did:key` credential was rejected as an unknown issuer.

## [2.1.0] - 2026-08-02

### Added

- Authority Freshness treats a change in authority state as a first-class input
  to trust freshness, alongside elapsed time and the consequence of the action.
  An authority publishes a signed `AuthorityState` credential carrying a
  monotonic `authorityEpoch` and a status. SessionVouchers and heartbeat
  requests record the epoch they were minted under, and for an action that calls
  for state freshness a verifier refuses a voucher minted under an older epoch,
  even when its time-decay trust still passes. The epoch comparison is local and
  needs no network call at action time; the top consequence tier stops trusting
  cached state and requires a live M-of-N co-sign read at the moment of the
  action. Available in the Rust core and the Python, TypeScript, Go, and
  WebAssembly bindings, signed with `eddsa-jcs-2022` and pinned by a shared
  interop vector. The design came out of a public discussion with Sudip
  Chatterjee ([@aiconsulting4future](https://github.com/aiconsulting4future)),
  who argued that freshness has to account for both elapsed time and authority
  state change, and who supplied the treasury and trading scenario where a
  credential stays cryptographically valid while no longer representing current
  authority.
- Reasoned Action Proofs are now in the Rust core (`core/vouch-core/src/reasoning.rs`):
  justification build, the canonical JCS justification digest, reasoned-action
  sign and verify, and escrow receipt build and verify. The core matches the
  Python reference (`vouch/reasoning.py`) byte for byte, including the stable
  reason strings, and is mirrored to the WASM build and the Go sidecar.
- Event-triggered intent recheck (the secondary seal). A heartbeat proves an
  agent is still running; it does not prove the agent's intent is current at the
  moment of a sensitive action. Someone who knows the pulse interval could line
  up a sensitive action to land in the gap between two heartbeats, riding on an
  intent sealed earlier in the interval. A sensitive action now reseals its
  stated intent at execution time: for a sensitive consequence tier a verifier
  requires a seal made after the last heartbeat boundary and within a
  configurable max age, and rejects a stale seal with a stable reason string
  (`intent_seal_stale:...`). Routine actions are unaffected. This composes with
  the existing justification and escrow primitives and adds no new cryptography.
  Shipped in the Rust core, the Python SDK (`vouch.intent_recheck`), the WASM
  build, and the Go sidecar, with shared cross-language interop vectors under
  `test-vectors/intent-recheck/`. The idea came from a public discussion
  contribution by Sriram Iyer, who described how a sophisticated actor could time
  malicious behavior to land between two heartbeats and proposed re-locking the
  current intent at execution time.

### Changed

- Data Integrity proofs use the W3C hashing algorithm for their signing input:
  the SHA-256 digest of the JCS-canonicalized proof configuration joined with
  the SHA-256 digest of the JCS-canonicalized document, proof configuration
  first. Proofs issued this way verify under conformant `eddsa-jcs-2022` and
  `mldsa44-jcs-2024` implementations. Verification also accepts the earlier
  signing input, so credentials issued before this change keep verifying.
- The post-quantum profile is a Data Integrity proof set. A post-quantum
  credential's `proof` is an array of two independent proofs, one
  `eddsa-jcs-2022` and one `mldsa44-jcs-2024`, each computed over the same
  document with only its own proof configuration. Each proof verifies on its
  own, so a verifier that understands one cryptosuite can still check that
  proof, and both must verify for the credential to be accepted.
- The ML-DSA cryptosuite identifier is `mldsa44-jcs-2024`, matching the W3C
  Quantum-Resistant Cryptosuites identifier. The earlier `mldsa44-jcs-2026`
  identifier is accepted on verification.
- ML-DSA proof values use base64url-nopad Multibase (`u`), the encoding the
  Quantum-Resistant Cryptosuites specification defines. The classical
  `eddsa-jcs-2022` proof value stays base58btc (`z`).
- The MCP server's `verify` tool resolves the issuer's key from the
  credential's DID (`did:key` offline, `did:web` over the network) and confirms
  the signature before returning a verdict. Callers that already hold the
  issuer key can pass it directly for fully offline verification.

### Deprecated

- The composite cryptosuite `hybrid-eddsa-mldsa44-jcs-2026`, whose single
  `proofValue` concatenated the two signatures, is retired. It is accepted on
  verification and is never emitted, so credentials issued before this change
  keep verifying.

## [2.0.0] - 2026-07-05

### Changed (BREAKING)

- Renamed the credential API to `sign` / `verify` across every SDK and the Rust core. `Signer.sign_credential` is now `Signer.sign`, `Verifier.verify_credential` is now `Verifier.verify`, and `sign_credential_hybrid` is now `sign_hybrid`. The same rename applies in the TypeScript, Swift, JVM, .NET, C++, and Go SDKs, and in the C ABI (`vouch_sign_credential` becomes `vouch_sign`, `vouch_verify_credential` becomes `vouch_verify`).

### Removed (BREAKING)

- Removed the legacy v0.x JWS credential path (`Signer.sign()` returning a JWS token, and the JWS `Verifier.verify()` / `check_vouch()`). Credentials are W3C Verifiable Credentials with `eddsa-jcs-2022` Data Integrity proofs.

### Added

- `vouch-mcp`: a Model Context Protocol server that lets any MCP client issue and verify Vouch Credentials (`sign`, `verify`, `create_session`, `check_revocation`, `get_identity`), over stdio or Streamable HTTP, with an optional post-quantum profile.

#### Robotics: living trust, revocation, and accountable safety record

The Python reference adds three robotics capabilities on the same
`eddsa-jcs-2022` credentials:

- `vouch.robotics.liveness`: a robot heartbeat carrying a per-interval motion
  digest (peak force, speed, speed near humans, zone breaches) with trust that
  decays unless a fresh, in-envelope heartbeat keeps arriving.
- `vouch.robotics.revocation`: surgical per-credential revocation via
  BitstringStatusList plus whole-DID kill via the existing registry.
- `vouch.robotics.safety_record`: a tamper-evident incident and near-miss ledger
  summarized into a portable, signed safety-record credential.
- `vouch.robotics.perception`: signed, hash-linked provenance for captured sensor
  frames (camera, lidar, audio, and more), so a robot can prove what its sensors
  saw and a substituted frame is detectable.
- `vouch.robotics.lease`: a short-lived, scope-bounded delegation lease a
  disconnected robot verifies and acts on offline, nesting across vendors.
- `vouch.robotics.physical_quorum`: a cryptographic two-person rule requiring M of
  N attested approvers before a high-consequence physical action is authorized.
- `vouch.robotics.lifecycle`: ownership transfer (chain of custody), key rotation
  (key history), and a signed decommission credential for a robot's whole life.
- `vouch.robotics.conformance`: machine-checkable profiles mapping robot credentials
  to ISO 10218/15066, the EU Machinery Regulation, the EU AI Act, and UL 3300, a
  deterministic conformance checker, and a signed conformance attestation.
- `vouch.robotics.pq`: hybrid post-quantum signing for robot credentials
  (hybrid-eddsa-mldsa44-jcs-2026), backward-compatible dual verification, and a
  re-signing migration path for a robot's decade-long service life.
- `vouch.robotics.embodiment`: cross-embodiment identity continuity, an embodiment
  credential binding an agent to a body and its hardware root, a continuity chain
  proving one accountable agent persisted across bodies, and a fork check.
- `vouch.robotics.custody`: a physical custody handoff chain across human and robot
  actors, a holder-at-time lookup, and condition localization of a state change to
  the responsible hop.
- `vouch.robotics.access`: bounded, revocable robot access to physical
  infrastructure, an operator-signed grant naming a resource, its operations, an
  optional zone, and a time window, paired with a robot-signed request the resource
  authorizes offline, plus shrink-only attenuation of a sub-grant.
- `vouch.robotics.fusion`: fused-sensor provenance, a signed attestation binding a
  robot's fused world model to the ordered set of input frame hashes and the fusion
  method that produced it, with an input digest that makes the input set
  tamper-evident and a check of each input against the robot's perception log.
- `vouch.robotics.wear`: wear and degradation attestation, a robot-signed wear level
  bound to its identity and hash-linked over time, with a deterministic rule that
  narrows its physical capability scope as it degrades, so the derated scope stays a
  valid attenuation of the original.
- `vouch.robotics.consent`: bystander-consent evidence, a robot binds the basis for a
  capture to the capture hash and its identity, holding only hashes, and a bystander
  signs a consent token bound to one capture and robot so it cannot be replayed.

Implemented in Python, TypeScript, Go, and the Rust core (flowing to the Swift,
Kotlin/JVM, .NET, C/C++, and WebAssembly wrappers), byte-identical and pinned by
the robotics interop vector.

#### Robotics: control, operating domain, swarm, and human handover

The Python reference adds four forward-looking robotics capabilities, each with an
interactive website demo and defensive disclosures:

- `vouch.robotics.teleop`: accountable teleoperation handoff, a signed chain of
  control-authority transfers between an autonomous policy and human teleoperators,
  with a controller-at-time lookup and a control-continuity check.
- `vouch.robotics.odd`: operating-domain conformance, an operator-certified operating
  domain and a robot-signed attestation that it stayed inside it, with a deterministic
  in-domain check.
- `vouch.robotics.swarm`: multi-robot swarm accountability, verifiable swarm membership
  and attribution of a collective action to its admitted members.
- `vouch.robotics.handover`: safe robot-to-human handover, a signed handover with the
  force and speed envelope at the release and a recipient acknowledgement bound to it.

Disclosed as PAD-095 through PAD-102. Cross-language ports follow.

## [1.6.3] - 2026-06-15

### Added

#### Claude Code integration for per-region attribution (PAD-061)

The editor wiring and demo for `vouch attribute`: a PostToolUse hook
(`vouch/integrations/claude-code/`) that records the assistant's Edit, Write,
and MultiEdit operations automatically, plus the `who_wrote_this` runnable
example. The attribution engine itself shipped earlier; this release adds the
Claude Code integration and the example on top of it.

## [Unreleased]

### Added

#### Robotics primitives across every language SDK (PAD-064 through PAD-070)

Six capabilities for robots and embodied agents, implemented once in the Rust
core (`core/vouch-core`, module `robotics`) and exposed through the UniFFI and
WebAssembly wrappers (Swift, Kotlin/JVM, .NET, C/C++, and the browser), plus
byte-identical reference implementations in Python (`vouch.robotics`), TypeScript
(`packages/sdk-ts/src/robotics`), and Go (`go-sidecar/robotics`):

- **Hardware-rooted identity**: a `RobotIdentityCredential` binding the robot key
  to a TPM or secure element, so the identity cannot be cloned to other hardware.
- **Model and config provenance**: a re-signable attestation of the model, weights
  hash, safety policy, and config hash, surviving over-the-air updates.
- **Physical capability scope**: force, speed, near-humans, zone, and shift-window
  limits, checked before each actuation, with narrow-only delegation.
- **Robot-to-robot handshake**: a three-message bounded-trust session gated by a
  `did:web` domain trust policy.
- **Black box and kill switch**: an AES-256-GCM encrypted, hash-linked, tamper-evident
  log, plus a verifiable emergency stop constrained to an attested authority.
- **Scannable passport**: a `vouch-passport:` URI for offline QR or NFC verification.

A shared interop vector (`test-vectors/robotics/vector.json`) pins the hardware-root
binding and the config hash, so a robotics credential signed in any language
verifies in every other.

#### Root-anchored hardware-rooted robot identity (PAD-103)

The robotics layer binds the hardware-rooted robot identity to the Root of Trust for
Machine Identity, so a verifier pinning one root confirms in a single offline check both
that a robot comes from a recognized manufacturer and that its identity key is
hardware-rooted:

- **`build_robot_identity`**: a manufacturer recognized by the pinned root to issue robot
  identities issues an authority identity whose subject references the robot's
  hardware-rooted key.
- **`verify_robot_identity_chain`**: anchors the manufacturer's recognition to the pinned
  root, verifies the robot's hardware attestation, and confirms the key the manufacturer
  vouched for is the exact key the hardware attested, with the same anchor-once model and
  reason-code style as the recognized-issuer authority layer.

Implemented in Python (`vouch.robotics.root_identity`), TypeScript, Go, and the Rust
core, with the root-anchored robot identity added to the Root of Trust interop vector
(`test-vectors/root-of-trust/vector.json`).

#### Halos safety-evidence recorder (NVIDIA Halos integration, PAD-105)

An evidence layer for a robot running an NVIDIA Halos-certified stack. Halos certifies
that the stack is safe and secure by design; this records what a specific robot actually
did and binds it to the robot's identity:

- **`SafetyEventRecorder`**: captures the Halos safety-event stream (the Outside-In
  Safety Blueprint components SIPP, SAIM, SEI, SDM, plus emergency stops and operator
  actions) into the tamper-evident, encrypted black-box.
- **`build_safety_evidence` / `verify_safety_evidence`**: the robot signs a
  `HalosSafetyEvidenceCredential` that seals the black-box head and entry count and binds
  them to its identity and to the Halos stack elements it ran on (IGX system-on-module,
  Halos Core, Blueprint applications). A verifier confirms, without the black-box key,
  that the record is unaltered, untruncated, attributable to that robot, and tied to the
  certified configuration, while the payloads stay confidential.

Implemented in the Python reference (`vouch.robotics.halos`) and the Rust core, exposed
through the curated robotics C ABI.

#### State Verifiability runtime (Specification §11, §15)

First-class implementation of the State Verifiability layer the spec
previously described as informative. Six new Python modules animate the
SessionVoucher VC format with a concrete renewal protocol:

- **`vouch.trust_entropy`** — verifier-side decay computation per §11.5.
 `compute_trust_at`, `evaluate_trust`, `check_trust_threshold`,
 `half_life_seconds`, `time_until_threshold`. Closes the previous gap
 where `decay_lambda` was round-tripped through credentials but never
 consumed by any verifier.
- **`vouch.behavioral_attestation`** — per-interval signal collector
 producing the §11.3 `behavioralDigest` (api calls, tokens consumed,
 resources accessed, intent drift). Thread-safe `BehavioralCollector`
 with three reference drift scorers (mean, max, EWMA).
- **`vouch.canary`** — commit/reveal chain per §11.3 / §11.7 giving the
 Heartbeat Protocol a dead-man's-switch property. `CanaryChain` on the
 agent side, `CanaryVerifier` on the validator side, both stateful and
 thread-safe.
- **`vouch.merkle`** — binary Merkle tree primitives with RFC 6962 domain
 separation. `MerkleTree`, `InclusionProof` (O(log n) selective
 disclosure), `compute_action_merkle_root` for the §11.3
 `actionMerkleRoot` field. Used by Heartbeat and adjacent to PAD-017
 Reasoning Trees and PAD-042 transparency-log anchoring.
- **`vouch.heartbeat`** — orchestration per §11.3. `HeartbeatRequest`
 wire format, `HeartbeatSession` (composes canary chain + behavioral
 collector + action tracker), `HeartbeatScheduler` (asyncio periodic
 firing with caller-supplied submit callback), `HeartbeatValidator`
 (single-validator implementation that issues SessionVouchers and walks
 per-session canary state and interval-index monotonicity).
- **`vouch.quorum`** — M-of-N federation per §11.6. `QuorumValidator`
 wraps a HeartbeatValidator with a role tag and optional weight;
 `HeartbeatQuorum` coordinates N validators and aggregates trust
 parameters across approvers (default: min `initial_trust`, max
 `decay_lambda`, min validity window, intersection of scopes).

#### BitstringStatusList

Reference implementation of VC-BITSTRING-STATUS-LIST for
credential-level revocation and suspension status (Specification §11.2)
across Python, TypeScript, and Go SDKs:
 - `StatusList` class (in-memory bitstring with gzip + base64url multibase encoding per W3C §4.2, 131,072-bit minimum, deterministic gzip headers across languages).
 - `build_status_list_credential` / `buildStatusListCredential` / `BuildStatusListCredential` issuers for `BitstringStatusListCredential` VCs.
 - `build_status_list_entry` / `buildStatusListEntry` / `BuildStatusListEntry` builders for the `credentialStatus` reference attached to a Vouch Credential.
 - `verify_status` / `verifyStatus` / `VerifyStatus` for verifier-side bit lookup with structural validation.
 - `build_vouch_credential` (and TS / Go equivalents) accept an optional `credential_status` / `credentialStatus` / `CredentialStatus` parameter to attach a status entry at issuance.
 - `StatusList.to_state_dict` / `from_state_dict` (and TS / Go equivalents) for persistence between issuer restarts, including the allocation cursor that is not recoverable from the encoded bitstring alone.
 - `FilesystemStatusListStore` (Python) reference filesystem-backed store with atomic writes.
- **HTTP fetcher for verifier-side status list retrieval** (`vouch.status_list_fetcher.StatusListFetcher`): in-memory TTL cache, conditional GETs via `ETag` / `If-Modified-Since`, configurable response-size limit, `force_refresh` for verification-failure handling. Uses the existing `httpx` dependency.
- **Cross-language test vector** at `test-vectors/bitstring-status-list/vector.json` with a deterministic generator (`generate.py`). Python and TypeScript implementations produce byte-identical encoded output for the same revoked indices; Go's `compress/flate` produces a valid DEFLATE stream that decodes equivalently (-required equivalence).

### Tests
- 48 Python tests, 32 TypeScript tests, and 39 Go tests covering construction validation, bit operations, encoding round-trip, structural validation, end-to-end revocation flow, state dict persistence, filesystem store atomicity, HTTP fetcher caching and conditional GETs, package exports, and cross-language interop.

## [1.6.0] - 2026-04-29

### Added

standards-aligned alignment with backward-compatible coexistence of the legacy v0.x JWS path.

- **Verifiable Credentials issuance** (`Signer.sign`): produces a VC Data Model 2.0 credential carrying the agent's intent (`action`, `target`, required `resource`), reputation, and optional delegation chain.
- **Data Integrity proofs** with the `eddsa-jcs-2022` cryptosuite (`Verifier.verify`): proof attaches as a sibling object on the credential, no Base64-wrapping of the payload.
- **JCS canonicalization** (`vouch.jcs`): RFC 8785 implementation. Cross-implementation interop verified against shared test vectors at `test-vectors/jcs/vectors.json`.
- **Multikey verification methods** (`vouch.multikey`): multibase + multicodec encoding for Ed25519 (`0xed01`) and ML-DSA-44 (`0x1207`). Algorithm-agnostic key resolution via `DIDDocument.get_ed25519_public_key()` (auto-falls-back to legacy JWK).
- **Hybrid post-quantum profile** (`Signer.sign_hybrid`): optional `hybrid-eddsa-mldsa44-jcs-2026` cryptosuite. Both Ed25519 and ML-DSA-44 sign the same JCS canonical bytes for graceful verifier downgrade. Aligns with NIST CNSA 2.0 / NSM-10 migration timelines. Requires `pip install vouch-protocol[pq]` for the optional `pqcrypto` dependency.
- **VC envelope helpers** (`vouch.vc`): `build_vouch_credential`, `build_session_voucher`.
- **Async verifier credential path** (`AsyncVerifier.verify`, `AsyncVerifier.check_vouch_credential`): mirrors the sync path with async DID resolution.
- **Three-language interop** with TypeScript (`typescript/`) and Go (`go-sidecar/`) producing byte-identical canonical form.
- **Three new defensive disclosures** (PAD-039, PAD-040, PAD-041) plus 16 amendments to existing PADs documenting Data Integrity embodiments and JCS-determinism properties.

### Changed
- `Signer` constructor now derives raw Ed25519 bytes from the JWK seed for the modern Data Integrity path. Existing callers using `Signer.sign()` are unaffected.
- `did_web.DIDDocument` adds `get_public_key_multibase()` and `get_ed25519_public_key()` helpers.

### Deprecated
- Legacy v0.x JWS paths (`Signer.sign`, `Verifier.verify`, `Verifier.check_vouch`) remain operational during the deprecation window. New code should prefer the credential methods.

## [1.5.0] - 2026-03-03

### Added
- C2PA Certificate Authority infrastructure
- Multi-layer sonic watermark embedding with Hamming(7,4) error correction
- Psychoacoustic masking for frequency-adaptive watermark amplitude
- Audio bridge routes for real-time watermarking service
- Prior art disclosures PAD-028 (cross-modal identity provenance) and PAD-029 (Eldear scam protection)

### Changed
- Bridge server now includes audio watermarking endpoints
- WASM core upgraded from single-layer to multi-layer spread-spectrum embedding
- Setuptools config excludes `vouch.pro` from published packages

### Fixed

- The TypeScript SDK's `Verifier.checkVouchCredential` now resolves a `did:key`
  issuer offline, as the Python reference and this SDK's own `verify()` already
  did. It previously accepted only issuers pinned as trusted roots, so a
  self-certifying `did:key` credential was rejected as an unknown issuer.
- Legacy single-layer fallback preserved for backwards compatibility in watermark detection

## [1.4.0] - 2026-01-05

### Added
- **Vouch Git Workflow** - One-command SSH signing for git commits
 - `vouch git init` - Configure SSH signing, install commit hooks, inject badge
 - `vouch git status` - Show current Vouch git configuration
- Commit trailer hook with Vouch-DID for supply chain security
- CI workflow for verifying Vouch signatures on PRs
- README badge injection ("Protected by Vouch")
- Chain of Custody (delegation chains) for multi-agent systems

### Changed
- Updated README with hero image and viral Quick Start
- Formatted entire codebase with ruff

### Fixed
- Resolved jwcrypto deprecation warnings
- Python 3.9 compatibility for type hints

## [1.3.1] - 2025-12-31

### Added
- `reputation_score` parameter to `Signer.sign()` 
- Reputation field in `Passport` dataclass
- Prior art disclosure system (PAD-001, PAD-002, PAD-003)

### Changed
- Updated documentation with visual diagrams

## [1.3.0] - 2025-12-28

### Added
- Apache 2.0 as default license
- Comprehensive README with use cases

### Changed
- Major README overhaul

## [1.2.0] - 2025-12-15

### Added
- Key revocation registry
- Reputation engine with event tracking
- Cloud KMS providers (AWS, GCP, Azure)
- TypeScript SDK (separate package)
- Redis-backed stores for all components
- Kafka integration for reputation events

### Changed
- License structure redesign

## [1.1.3] - 2025-12-10

### Added
- Comprehensive test suite (76 tests)
- AsyncVerifier for concurrent verification
- Caching layer (Memory, Redis, Tiered)
- Rate limiting with Redis support
- Nonce tracking for replay protection

## [1.1.0] - 2025-12-01

### Added
- Audio signing for real-time voice
- Key rotation with RotatingKeyProvider
- Agent registry for key discovery
- Metrics collection with Prometheus format

### Changed
- Improved verifier performance

## [1.0.0] - 2025-11-15

### Added
- Initial release
- Signer with Ed25519 keys
- Verifier with DID resolution
- JWS token format
- Basic documentation

[Unreleased]: https://github.com/vouch-protocol/vouch/compare/v1.5.0...HEAD
[1.5.0]: https://github.com/vouch-protocol/vouch/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/vouch-protocol/vouch/compare/v1.3.1...v1.4.0
[1.3.1]: https://github.com/vouch-protocol/vouch/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/vouch-protocol/vouch/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/vouch-protocol/vouch/compare/v1.1.3...v1.2.0
[1.1.3]: https://github.com/vouch-protocol/vouch/compare/v1.1.0...v1.1.3
[1.1.0]: https://github.com/vouch-protocol/vouch/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/vouch-protocol/vouch/releases/tag/v1.0.0
