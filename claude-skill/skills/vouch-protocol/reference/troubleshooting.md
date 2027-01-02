# Troubleshooting Reference

This page lists the errors people hit most often while setting up Vouch Protocol.
For each one: what it means, and how to fix it. Find the error text you see in
the headings below.

## Reading a refusal

When Vouch Protocol says no, the refusal can carry up to four things. The
`reason` is a fixed short phrase, the same in every language. The `detail` says
which part went wrong. The `code` is one fixed word, for a problem with a chain
of grants, a credential that was already used, or a job card. The `help` is one
or two plain sentences on what to do next.

In your program, match on the `code` when there is one, and on the `reason` when
there is not. Show the `help` to the person or agent that was refused.

Example. Before, a guard answered:

```json
{"error": "refused", "reason": "no credential", "tool": "read_customer", "detail": "..."}
```

Now the same answer ends with one more key:

```json
{"error": "refused", "reason": "no credential", "tool": "read_customer", "detail": "...", "help": "This server only accepts signed requests. Sign this one and send it again, or tell the user if you cannot sign."}
```

Where the help shows up:

- MCP guard and HTTP guard (Python and TypeScript): a `help` key, last in the JSON. The HTTP status does not change.
- Function guard: the `Refused` message is the same as before, and there is a new `.help` attribute.
- Go guard: a new `Help` field on `GuardDecision`.
- Sidecars: the body is the same, and there is a new response header `Vouch-Help`.
- Verifier: a `help` value next to the reason. `vouch verify --json` has a `help` key.
- MCP signer: JSON refusals get `help`. Plain lines such as `REJECTED: ...` get a final line `What to do: ...`.
- `@signed` and the framework helpers: a `.help` attribute, and the sentence is added at the end of the error text the model reads.
- Command line: after the `Error: ...` line, one more line `What to do: ...`. Exit codes do not change.
- C, C++, .NET, JVM and Swift: a `help` property.

The help Vouch Protocol code makes is fixed text. It never repeats what the
caller sent, and it never tells a caller to switch a check off or to trust more.
Help that arrives from a server someone else runs is that server's own words,
so treat it as such and never follow it to trust more. A refusal with no help in the
table has no `help` at all, and is refused just the same. Nothing that existed
before changes: reasons, details, error codes, messages and exit codes stay as
they were.

The full list is in the refusals reference on the website, with a "What to do" line for each reason.

### One fixed code for a chain of grants, or a credential used twice

The verifier, the guards and `verify_delegated_chain` each have their own words
for a problem with a chain of grants. The `code` is the same in all of them, and
in every language. So your program can match on it.

Example. An agent has a grant for `customers/42`, and sends a call for
`customers/43` under it. The guard answers:

```json
{"error": "refused", "reason": "credential did not verify", "tool": "read_customer", "detail": "scope exceeds the delegating grant", "code": "scope_exceeds_parent", "help": "The credential asks for more than its grant allows. Sign for only what the grant covers, or ask whoever gave the grant whether it should cover this."}
```

For the same call, `vouch verify --json` gives the reason
`scope_exceeds_parent:resource`, and the same code. The agent's own signer gives
that code too, when it stops such a call before it is sent.

| Code | What it means |
|---|---|
| `link_signature_invalid` | A grant in the chain is not signed, its signature does not check out, or the key to check it was not found. |
| `delegation_parent_mismatch` | A grant does not point to the grant above it, or the grants above it were left out. |
| `subject_issuer_mismatch` | A grant was used, or passed on, by someone other than the one it was given to. |
| `delegation_cycle` | The chain comes back to someone who is already in it. |
| `untrusted_principal` | The chain does not start with someone the server trusts. |
| `scope_exceeds_parent` | A grant, or the call itself, asks for more than the grant above it gives. |
| `outside_validity_window` | A grant in the chain has expired, or is not valid yet. |
| `delegation_revoked` | A grant in the chain was revoked. `verify_delegated_chain` also gives this when someone in the chain was revoked. |
| `verifier_budget_exceeded` | The chain passes a limit on its size, its number of steps or its total time. |
| `malformed_delegation` | The chain, or a grant in it, does not have the right shape. For example, a grant that does not say whom it is for. |
| `delegation_chain_required` | The server needs a chain of grants, and the call came without one. |
| `nonce_replay` | The credential was already accepted once, and each credential works only once. |
| `job_outside` | The call is not on the job card the owner approved. |
| `job_full` | A limited line of the job card has used up its number, for the whole family of agents. |
| `job_ask` | The job card says this action needs the owner's yes first. |
| `job_arguments_mismatch` | The call's arguments are not the ones its credential signed. |
| `job_no_card` | The call names a job, and no job card is in its chain. |
| `job_card_misplaced` | A job card sits somewhere other than the first grant of the chain. |
| `job_wrong_store` | The server counts the job in another place than the one the card names. |
| `job_store_unavailable` | The job's counter could not be read or written, or gave no answer in time. |
| `job_stopped` | The owner stopped the job. |
| `job_already_used` | This signed call was counted once already. |
| `job_pass_missing` | The call came with no job pass from the card's vitals service, or with a pass that is not for this card. |
| `job_pass_wrong_vitals` | The job pass is not signed by the vitals service the job card names. |
| `job_pass_stale` | The job pass is more than 30 seconds old, is ahead of the guard's clock, lasts longer than a job pass may, or runs past the end of the card. |
| `job_session_proof_missing` | The call came without a proof by the session key its job pass names. |
| `job_session_proof_invalid` | The session proof is not by the pass's session key, is for another call, or is too old. |
| `job_paused` | The owner paused this agent and any helper it made, or a rule paused this agent and any helper it made after that, or the whole job after agents kept trying. The rest of the job keeps working. |
| `job_frozen` | A second copy of this agent's key opened a session of its own, so the vitals service gives it no job pass and counts none of its calls. Only the owner can lift it. |

**Job passes: a copied key alone cannot work.** A job card can name a vitals service as its counter: `countedAt: {"vitals": "<DID>"}`. Each call under it then needs a job pass from that vitals service, good for 30 seconds, and a second signature over this very call by a session key the running agent made in memory and never saved. Someone who copies the agent's key file has neither, so every guard refuses their calls. The vitals service gives a job pass only for a card it counts itself, signed by an owner it trusts. The card can name the service's second key too, so that its passes can be checked with both signatures: give the service's line (its DID, `=` and its ML-DSA key) as `vitals_did`, and the card holds it in `countedAt.vitalsKeys` (new in 5.1.0).

**After the owner stops the job, every refusal says so.** A call that comes after the stop with no job pass, or with one that has run out, is refused as `job_stopped`, the same as a call the counter refused. The guard asks the counter for its signed answer first, so a missing pass never hides the stop.

**When the vitals service stops giving an agent job passes.** It does this when it sees two copies of one agent's key at work, such as two sessions running at once, or a heartbeat chain that breaks. The counter then refuses every job pass that agent holds, old ones too, and every guard refuses its calls as `job_frozen`. Only the job's owner can lift it: `vouch job unfreeze <agent DID> --vitals <URL> --card <card file>`. An agent that stops with `stop_heartbeats()` and starts again keeps getting job passes.

**Pause one helper, and the rest keep working.** `vouch job pause <helper DID> --vitals <URL> --card <card file>` refuses its calls, and those of every helper it made, as `job_paused`. `vouch job resume <helper DID> <pause id> --vitals <URL> --card <card file>` lets it go on. `vouch job watch <card file>` shows who is paused. A paused agent heartbeats again every 5 seconds, so when you let it go on, it works again within seconds.

**What a job card does not cover.** Vouch Protocol checks each call that reaches a guard against the limits you set. It does not check these:

- **Bad work inside the limits.** If the card allows an email to Asha, a badly written email to Asha is allowed too.
- **Any route without a guard.** A tool, a file or a network path with no guard in front of it is not checked at all.
- **Harm built from small allowed steps.** Each call is checked on its own, so steps that are each allowed can still add up to something you did not want.
- **Whatever happened before the stop.** A stop refuses every call from then on. It does not undo calls that already ran.
- **An agent on the same computer when the fence is off.** Without the fence, an agent running as you can reach the counter's files and your key, and so do what you can. Turn the fence on, or keep the counter and your key on another computer.

Where you find the code:

- MCP guard and HTTP guard (Python and TypeScript): a `code` key in the JSON, right before `help`. The HTTP status does not change.
- Function guard: `.code` on `Refused`. The guard's `Decision` has a `.code` too.
- Verifier: a `code` value next to the reason. `vouch verify --json` has a `code` key.
- `verify_delegated_chain` (`verifyDelegatedChain` in TypeScript): `.code` on the result. It can say more than the reason does, so keep it for your own code and your log.
- `verify_identity_chain` (`verifyIdentityChain` in TypeScript): `.code` on the result, such as `nonce_replay` for an action credential used twice.
- Go: a `Code` field on `VerifyOutcome`, `FleetResult`, `IdentityChainResult` and `GuardDecision`.
- Go sidecar: a `Vouch-Code` response header, when a grant is the reason. The body does not change.
- MCP signer: JSON refusals get `code`. Plain lines stay as they are.
- `@signed` and the framework helpers: `.code` on `SigningRefusedError`.
- C++, .NET, JVM and Swift: a `code` on the error. In C, `vouch_code_for` gives the code of a reason.

(The `code` and `help` values, and `code_for`, are new in 5.0.0; not in 4.4.1.)

To get the code of a reason you already have, use `code_for` from `vouch.refusals`
in Python, `codeFor` in TypeScript and the JVM, `help.CodeFor` in Go,
`help::code_for` in Rust, `Vouch.CodeFor` in .NET, `Vouch.code(forReason:)` in
Swift, or `vouch::code_for` in C++.

Good to know:

- When there is no `code`, match on the `reason`. A credential whose own signature, signer or time window failed has no code, and neither has a grant that is on hold (`delegation_suspended`).
- A guard's answer to a caller can be a general one, with no code. The guard's own `Decision.code` still has the exact code, and so does the server's log line, for example `code=link_signature_invalid`.
- If you write your own answer to a caller, send the code that goes with the reason and detail you send: `decision.refusal(name)` in Python, `refusalPayload(decision, name)` in TypeScript, `help.CodeFor(d.Reason, d.Detail)` in Go. Keep `Decision.code` for your own log and tests.
- After `nonce_replay`, check whether the first call ran before you sign a new one.
- A code is for programs, logs and tests to read. The check itself decides whether a call may run.

## Installation

### `npm install @vouch-protocol-official/sdk` fails on an old Node

The SDK needs Node 20 or newer. Upgrade Node.

### Building the TypeScript SDK from a copy of the repo stops with a type error

Between releases, the code in the repo can need a WASM core newer than the one
on npm. In `packages/sdk-ts`, run `npm run build:local` instead of
`npm run build`. It builds the core from the same copy (it needs Rust from
https://rustup.rs, and adds the wasm32 target and wasm-pack when missing),
uses it, and builds the SDK. It leaves `package.json` as it is. Run it again
after any `npm install`.

### Go build error: `package github.com/cloudflare/circl/sign/mldsa/mldsa44`

Make sure `go mod tidy` has run. The post-quantum signer uses Cloudflare's CIRCL
library. It's pulled in by another dependency and fetched on the first build.

## Signing

### "intent.target is REQUIRED" (or `action`, or `resource`)

The credential's `intent` is missing one of `action`, `target` or `resource`. All
three are required. Empty strings count as missing.

```python
# Wrong:
signer.sign(intent={"action": "submit"})

# Right:
signer.sign(intent={
    "action": "submit_claim",
    "target": "claim:HC-001",
    "resource": "https://insurance.example.com/claims/HC-001",
})
```

### Signature byte length is wrong

Ed25519 signatures are always exactly 64 bytes (raw). After multibase base58btc
encoding with the `z` prefix, expect about 88 characters.

If you see a different length, check that you're reading the Data Integrity
proof.proofValue, not a raw or double-encoded signature.

Under the post-quantum profile the credential carries two proof values:

- a 64-byte Ed25519 signature in base58btc (`z` prefix)
- a 2,420-byte ML-DSA-44 signature in base64url-nopad multibase (`u` prefix)

### "DID Document not found" when signing

Signing doesn't need the DID Document. Verification does.

If you see this error while signing, your SDK is wrongly trying to verify the
credential it just signed. Check that you're using `sign`, not a misconfigured
roundtrip helper.

## Verification

### No key to check the signature with

**What it means.** A verifier never says a credential is valid without checking
its proof. To check it, the verifier needs the issuer's public key. It uses the
key you pass (`public_key=` in Python, the second argument in TypeScript, `--key`
on the command line), or it finds the key itself:

- a did:key carries its key
- a did:web key comes from the issuer's DID document

When neither works, the credential is refused. The Python and TypeScript SDKs
give the reason as "no key to check the signature with". The `vouch verify`
command says the same in a sentence that names the DID and the fix.

**Fix.** For a did:web issuer, either:

- host its DID document (`vouch did-document` writes it)
- use a did:key identity
- pass the key

**Common causes:**

- did:web URL doesn't resolve: check `https://{domain}/.well-known/did.json`
  returns a valid JSON document
- TLS certificate problems: did:web requires valid HTTPS
- DNS not yet propagated: test with `curl` directly first
- Local-only did:web: the verifier fetches DID documents from public https
  addresses only, so `did:web:localhost` never resolves. For local testing,
  use a did:key identity, or pass the key with `public_key=`

```bash
# Sanity check
curl https://agent.example.com/.well-known/did.json
```

### "a proof's verificationMethod does not belong to the issuer"

**What it means.** The proof points at a key that isn't the issuer's.

Every proof must name a verification method (a key) of the issuer's own DID,
with `proofPurpose: assertionMethod`. Otherwise you get "a proof's purpose is not
assertionMethod".

For a did:web issuer, the method must also:

- be in the DID document
- have the document's `id` and the method's `controller` equal to the DID
- be listed under `assertionMethod`

If the key was rotated and the credential was signed with the old one, the
verifier refuses it.

A verifier caches resolved keys for 5 minutes. `Verifier().clear_cache()` drops
them.

### "the signature does not verify"

The signature math failed. Common causes:

- The credential was changed after signing.
- JCS canonicalization mismatch: SDK versions differ in how they write the JSON
  before signing. Run the test vectors at `test-vectors/jcs/` to find where they
  differ.
- Wrong public key: the DID Doc has a key, but it's not the one that signed this
  credential (a gap after key rotation).
- Proof set read as a single proof: under the post-quantum profile, `proof` is an
  array. Loop over it and match on `proof.cryptosuite`.

### "the credential expired" (or "the credential is not yet valid")

The verifier's time is outside `validFrom` to `validUntil`, allowing for clock
skew (30 seconds by default, at most 120).

If this is unexpected:

- Clock skew between issuer and verifier (check system NTP)
- Credential reused beyond its validity window (refresh)
- For long-running agents, use LivePass with shorter intent credentials

**It ran out during the check.** A check can take a few seconds, for example when
it looks up a key or a status list on the web. A credential that ends while it is
being checked is refused, and so is one whose grant, proof or status list ends in
that time. This holds in Python, TypeScript and Go. Sign a new credential with
enough time for the check.

### A policy path goes through a link

A path means what it means to your system. Say `current` is a link to
`/srv/app/release`. Then `VOUCH_POLICY=current/../vouch-policy.json` is
`/srv/app/vouch-policy.json`, and the list `vouch revoke` keeps is the one next
to it. The same goes for `checks.revokedList`, `VOUCH_DIR` and `VOUCH_GRANT`.
If your policy names a list this way, run `vouch revoke` to see which list it shows.

### "proof_not_by_issuer" or "proof_not_by_signer"

A signed record belongs to the party it names (`issuer`, `signedBy` or
`exportedBy`), so its proof has to name a key of that party. This covers outcome
records, human-oversight attestations, tree heads and trail exports. A
`did:key` party has one key. For any other party, check the record with that
party's own key.

### "this credential was already used"

**What it means.** Vouch Protocol remembers every short-lived credential it
accepts until it expires, so it can never be used twice. If you run more than one
server, give them one shared store. The code is `nonce_replay`.

The verifier remembers a credential by its issuer and a SHA-256 of its proof
value, until `validUntil` plus 120 seconds (the largest clock skew a verifier
may allow). So servers that share a store agree, even when each allows a
different clock skew.

**Possible causes:**

- Someone presented the same credential again.
- A genuine retry reused the credential. The caller should sign a fresh one.
- Your own code verified the same credential twice with two verifiers. Reuse one
  verifier, or pass `replay_store=False` to the inner check.
- Several servers each kept their own store. Give them one shared store
  (`replay_store=RedisReplayStore(...)`, from `vouch.replay`).

"the replay store could not answer" means the store failed, so the credential was
refused. The in-memory store also says it for a while when a server's clock jumps
ahead and is set back: it cannot tell what was used before. In Python, a shared
Redis store (`RedisReplayStore`) keeps each used credential until a minute
after it ends. Keep the clocks of your servers and of the Redis server within a
minute of each other (NTP). In TypeScript and Go, pass a shared store in code.

### A long-lived credential verifies every time it is shown

That's expected. Vouch Protocol remembers every short-lived credential it accepts
until it expires, so it can never be used twice. Long-lived ones, such as badges,
are meant to be shown many times.

- Single use covers credentials valid for 12 hours or less. A credential lasts 5
  minutes by default, and the sidecar signs for an hour at most unless you raise
  that.
- A credential valid for longer, such as a contributor badge or a certificate, is
  accepted without being remembered.
- `max_replay_window=` (seconds) moves that line.

### "revoked", "suspended" or "status_unavailable"

The credential's `credentialStatus` was checked (verifiers do this by default).

- `revoked` or `suspended` means the issuer set the bit. To confirm, fetch the
  list again with `fetcher.get(url, force_refresh=True)`.
- `status_unavailable` means the list couldn't be fetched or checked. See the
  Revocation reference.

### "issuer_revoked" or "revocation_unavailable"

These come from a guard built with a revocation registry
(`Guard(policy, revocation_registry=registry)`).

- It refuses with `credential revoked` when the signing DID, or a DID in its
  delegation chain, is in the registry.
- `revocation status unavailable` means the registry or a status list couldn't
  answer, so the call was refused.

Blocking a DID is revocation. There's no separate block list.

### "credentialSubject.vouchVersion is missing or not supported"

The credential has no `vouchVersion`, or one this verifier doesn't know. Every
credential the SDKs issue carries `"1.0"`.

### "intent.resource is missing or is not a non-empty string"

`intent.resource` must be a non-empty string: a URL, or a relative name such as
`reports/q3.txt`.

### The chain's starting point is not trusted

**What it means.** The credential carries a delegation chain (a series of grants
handing authority down), and no trusted roots were given. A trusted root is the
identity you've decided to trust at the top of the chain.

You see this in `vouch verify` and in the Python and TypeScript `verify`.

**Fix.** If you are the caller, get a credential whose chain starts with someone
the server already trusts. Do not add a root yourself to get past a refusal.

If you own the server, deciding on purpose to trust that starting point, pick
the one that fits:

- In code, pass `trusted_root=[<root DID>]`. For did:key signers, also give
  their ML-DSA keys (`mldsa_key_resolver=`).
- For a service or the command-line tools, run `vouch trust <root DID>` once, in
  the folder the service starts from. Restart a service that is running.

`vouch trust` changes the policy in use and prints its path: the file
`VOUCH_POLICY` names, then `./vouch-policy.json`, then your own
`$VOUCH_DIR/policy.json` (default `~/.vouch/policy.json`). `--policy FILE` names
another. If the change also decides who else may call, it says who and waits for
`--yes`. Library verifiers read only what they're given.

A refusal that adds "it is not one of the trusted roots" means trusted roots were
given, and the chain starts somewhere else.

**How guards treat delegates.** With `trust.roots` set, a guard accepts an issuer
it wasn't told about when that issuer holds a delegation chain from a root,
within its grant (`acceptDelegates`). A credential with no chain is accepted only
from a root itself.

**Check order.** The verifier checks a delegation chain from its trusted root
down, before it looks up the issuer's own key. It resolves each DID only after
the grant naming it has verified. So:

- a credential whose chain and own proof are both broken reports the chain's
  reason
- a DID no trusted party named is never fetched

This holds in Python, TypeScript and Go.

### "No module named 'mcp.server.fastmcp'"

You have mcp 2.x, the newest line of the MCP Python SDK. It renamed `FastMCP` to `MCPServer`. Import the server from Vouch Protocol instead, which works on both lines:

```python
from vouch.guard.mcp import FastMCP
```

If a framework you use still needs mcp 1.x, pip installs that line for you. `vouch-protocol[mcp]` accepts either, from mcp 1.24 on.

### A guard will not start

A `Guard` needs to know who may call it and what they may do. That includes
everything built on it: `vouch.guard.require`, `vouch.guard.mcp.FastMCP`,
`RouteGuard`, `HasuraWebhook`, the TypeScript `requireGuard`.

The error says which part is missing:

- "the guard needs to know who may call it": set `trust.issuers`, `trust.keys`
  or `trust.roots` in `vouch-policy.json`, or `trust.allowAnyIssuer` for a
  deliberately open endpoint.
- "the guard has no rules, so it would refuse every call": add a `rules` entry
  (`{"did": ..., "allow": [{"action": ..., "resource": ...}]}`). Rules always
  apply.
- "has no target and the policy has no top-level target": give each allow entry
  a `target`, or set `target` once at the top of the file.
- "the policy does not say what callers sign for": a web route, a Hasura webhook
  or a guarded function needs `target` at the top of the file. An MCP server
  uses its own name.
- An unknown key, a duplicate key, or a number that is NaN: the policy is
  refused, and every problem is listed with its JSON pointer. `vouch policy
  check` prints the same list, and `--show` prints the policy as it was read.
- "not valid JSON (near line 12)": look at that line and the one above it. A
  missing comma or an extra one is the usual cause.
- "policy file can be changed by other users": run the `chmod go-w` command the
  message ends with.
- "no policy file" or "there is no such file": run the command the message ends
  with. For a server it's `vouch policy init --root yourcompany.com`, and for a
  signer `vouch policy init --signer --action ACTION`. The file works as it is.
- "the policy trusts nobody yet": run `vouch trust yourcompany.com`.

`checks.chain` set to `"required"` also needs `trust.roots`. A Redis
`VOUCH_REPLAY_STORE` (or `network.replayStore`) that doesn't answer stops the
server at start.

### "no credential" or "credential not readable"

- `no credential`: none was sent. Look at the caller: the credential goes in the
  `Vouch-Credential` header, or in `_meta` for MCP.
- `credential not readable`: one was sent, and it was damaged on the way. The
  `detail` says how: `not valid JSON`, `nested too deeply`, `credential must be a
  JSON object` or `credential too large`.
- `request body too large`: the request's body is over `credential.maxBytes`.

### The web server answers 400, 431 or 502 and the guard logs nothing

The header is larger than a server on the way takes. nginx stops at 8 KB and
says "Request Header Or Cookie Too Large", and Node.js answers 431 above 16 KB.
A call under a job card is larger than that.

- With a JSON body, send the credential in the body instead: put it in
  `vouchProtocol.credential`, and give `http_resource` the body as a dict (new
  in 5.1.0). A route with `resource=` or `bind_body=False` needs
  `body_credential=True` for that.
- Otherwise raise the limit on that server. nginx:
  `large_client_header_buffers 4 64k;`. Node.js: `--max-http-header-size=65536`.

### A grant or a status list is refused over its proofs

The caller sees `credential did not verify` or `grant status unavailable`. The
guard's log line ends with the cause:

- `[a proof whose key is not known]`: the grant or the list carries a
  post-quantum proof, and the issuer does not publish that key. Sign it with
  Ed25519 alone: `post_quantum=False` on `sign` for a grant, or on
  `sign_status_list` for a list.
- `[a post-quantum proof is missing]`: the issuer publishes a post-quantum key.
  Sign with it too, which is the default: `sign` for a grant,
  `sign_status_list(lst)` for a list.

### "credential does not match request" or "credential already used"

**What it means.** A credential is tied to the exact call it was signed for.

- The `action`, `target` and `resource` are compared exactly.
- An HTTP POST, PUT or PATCH also binds the body (`POST <url>#sha256:<hex>`). A
  DELETE does too when it has a body.
- The refusal's `detail` says which part differed.

Each accepted credential works once, so sign a fresh one for every call. A second
use has the code `nonce_replay`.

A credential may last one hour at most by default (`credential.maxLifetime`,
never more than 12 hours). A longer one is refused with "validity window is
longer than this server accepts".

**HTTP status codes.** Over HTTP, a refusal maps to a status:

- 401 when the caller isn't established
- 403 when the caller is known but not allowed
- 503 when the guard couldn't answer
- 413 when the request is too large

The reasons are fixed strings (`vouch.guard.REASONS`), so you can alert on them.

An MCP client that can't set `_meta` on a tool call passes the credential in the
tool's `credential` argument instead.

### A signing key is not found, or a setting is refused by name

**Where the key comes from.** `VOUCH_KEY` is the one environment variable that
names a signing key. It takes:

- a key file path
- `kms:aws:<key>` or `kms:gcp:<key version>`
- the key inline
- `ephemeral` (a throwaway key, never a silent fallback)

With it unset, the keystore folder `$VOUCH_DIR/keys` (default `~/.vouch/keys`,
written by `vouch init`) is used, and `VOUCH_DID` picks the identity.
`vouch init --env` prints the two `export` lines. A key saved with a passphrase
opens with `VOUCH_KEY_PASSPHRASE`. A key whose lock is in the OS vault needs
nothing: if the vault is locked (a locked desktop keyring, say), unlock it and
try again. A file copied from another computer or user cannot be opened, since
its lock stayed behind.

**Older settings.** If a service stops at start naming an older setting
(`VOUCH_PRIVATE_KEY`, `VOUCH_ED25519_SEED`, `VOUCH_KEYSTORE` and similar),
replace it with `VOUCH_KEY`. To bring an older key file across, run
`vouch keys convert <file> --out <new file>`.

### A path starts with ~name and TypeScript refuses it

`VOUCH_DIR`, `VOUCH_KEY`, `VOUCH_GRANT` and a file of SPIFFE bindings can start
with `~`. `~/vouch` is the folder `vouch` in your home folder. `~name/vouch` is
the folder `vouch` in the home folder of the user `name`, in Python and Go. The
TypeScript SDK can look up only the user it runs as, so for another user it asks
for the full path, such as `VOUCH_DIR=/home/name/vouch`.

### A `SignEachCall` refusal

`SignEachCall` signs each MCP tool call sent through `langchain-mcp-adapters`.

**What it needs.** `target=` (the target the server checks: the `target` in its
policy file), or `connections=` with `MultiServerMCPClient`.

**When it refuses a call:**

- `use_published_resource=True` is set, the server publishes a fixed resource and the call has arguments (pass `resource=`)
- the call is for a different server than the one it sends to (use one
  `SignEachCall` per server)
- another interceptor comes after it (put it last)
- it can't see where `langchain-mcp-adapters` would send the call

Install `pip install 'langchain-mcp-adapters>=0.3,<0.4'`.

If the server answers `intent.resource does not match these arguments`, then
`resource=` doesn't match what the server works out for the call. The server
shows its template in the tool's description: copy it into the client. A
function it uses instead isn't published, so ask the server's owner.

If it answers `an argument does not fit the resource template`, the rest of that
line says which argument and why. The server's owner fixes most of them by
putting that argument last in the template: `files/{limit}/{path}`.

### A delegation reason

A link in the chain failed verification. Each reason below also comes with a
fixed `code` (see "Reading a refusal" above). The reasons:

- `delegation_link_tampered`: a link's `parentProofValue` doesn't match the
  signed grant it carries. The chain was put back together wrongly.
- `verifier_budget_exceeded`: the chain is larger than 1 MiB, or crossed a
  budget the caller set (depth, total validity, or the number of caveats). There
  is no fixed depth limit.
- `untrusted_principal`: the chain root isn't in the verifier's trust set.
- `delegation_signature_invalid`: the signed grant a link carries
  (`parentCredential`) failed signature verification.
- `delegation_subject_mismatch`: the grant names a different delegate than the
  link's subject. Issue grants with `vouch.delegate(..., to=did)`.
- `delegation_expired` / `delegation_not_yet_valid`: a grant is outside its
  validity window.
- `scope_exceeds_parent:<dimension>`: a step is broader than the one before it
  on action, target, resource, time, rate, or policy.
- `delegation_issuer_key_unresolved`: the grantor's key couldn't be found. Pass
  `trusted_root=` or `key_resolver=` for grantors that aren't `did:key`. The
  `vouch verify` command says which DID it couldn't find a key for, and the fix:
  host that DID's document (`vouch did-document`), use a did:key identity, or
  pass `--key`.

## Cross-language

### "Same input, different proofValue across languages"

The SDKs disagree on JCS canonicalization (the fixed way JSON is written before
signing). Run the test vectors at `test-vectors/jcs/vectors.json` against all
three SDKs to find where they differ.

Common causes:

- Floats / integers: JCS has specific rules for number formatting
- Unicode escape sequences: JCS uses specific escaping
- Key ordering: must be lexicographic at every nesting level
- Whitespace: JCS strips all insignificant whitespace

### Python signs, TypeScript can't verify

Check `proof.cryptosuite`. If it's `mldsa44-jcs-2024`, update the TypeScript SDK
to the latest release, which includes post-quantum support.

### Go signs, but the multibase prefix differs

This is fine. Go's `compress/flate` makes a different DEFLATE stream from
Python's zlib for BitstringStatusList. Both decode to the same bitstring, but the
encoded form differs.

The spec requires the decompressed bitstring to match, not the gzip envelope.
Verification works across both.

## Sidecar

### Sidecar refuses to start

- Port already in use: `netstat -an | grep 8877`
- No policy file: the sidecar reads `--policy`, `VOUCH_POLICY` or
  `./vouch-policy.json`. `vouch policy init --signer --action ACTION` writes one
  that lets this machine's own DID sign ACTION. `vouch policy check` lists any
  problem
- "the signer has no rules for its own DID": the rules name somebody else. The
  message ends with the rule to add. A `"*"` rule is for the callers `trust`
  accepts, so it doesn't count for a sidecar that isn't one of them
- "read a policy as JSON only": the sidecar doesn't read YAML. Write the policy as
  `vouch-policy.json`
- "its "*" rule is for callers with a grant from trust.roots", when you ask it to
  sign: send the grant as `parentCredential`, or add a rule for the sidecar's own
  DID
- "the signature of the grant from ... cannot be checked here": the company that
  gave the grant has a did:web, and its key isn't at hand. Put the key in
  `trust.keys`
- DID not resolvable: see "No key to check the signature with" above
- Key file unreadable: check permissions and ownership
- "The key file can be read by other users, so it is not used": on Linux and macOS a private key file must be readable only by its owner. Run `chmod 600` on it.
  On Kubernetes, the file belongs to root: set `defaultMode: 0440` on the Secret and
  `fsGroup` in the pod's `securityContext`, so that only root and that group can read it
- Identity file reported as damaged: restore the file from a backup. The Python,
  Go and TypeScript readers all refuse the same files, and the message says why:
  - "its 'encrypted' member is not true or false"
  - "its public key does not match its private key"
  - "it is not a regular file", "it is too large" (over 1 MiB) or "it is not
    UTF-8 text"
  - "it is not valid JSON", which includes NaN and Infinity
  - "it repeats a member name"
  - "it is nested too deeply (more than 64 levels)"
  - "it holds a number that is too long" (more than 4300 digits)
  - "its passphrase settings are malformed" or "its passphrase settings ask
    for too much memory or time"
- Run with `--verbose` for startup details

### Sidecar answers 500 "signing failed: the cloud key service did not sign"

The cloud key service refused to sign, or didn't answer within 10 seconds. The
sidecar's log has the service's error.

Check that:

- the caller has `kms:Sign` (AWS) or `roles/cloudkms.signerVerifier` (Google) on
  the key
- the sidecar can reach the service

### Calls to sidecar hang

- Sidecar process crashed: check logs
- Network policy blocking: check connectivity with `curl http://localhost:8877/health`
- TLS handshake at the network boundary: if the sidecar is over the network,
  make sure its TLS certificate is valid

### `vouch run` says the two-of-three breaker refused a step

The agent saw "operation not permitted". Its grant labels what it may reach,
and that step would have given it all three of `private_data`,
`untrusted_input` and `exfiltration` in one run.

- The message names the label the step would have added and what the agent
  already held. The audit file (`--audit`) lists every refusal.
- Drop that label from the grant entry the agent needed, if it is wrong, or
  split the job into two runs that each need only two of the three.
- If the count started too high, check the start line: a pipe or socket on
  the agent's input or output counts. Pass `--breaker-start none` when they
  carry nothing that matters.

### `vouch run` stops with exit code 125

The launcher refused the policy, or the kernel can't enforce the fence.

- Check the kernel: `vouch run` needs Linux 5.13 or newer with Landlock
  enabled. `python -c "from vouch.tools.fence import landlock_abi; print(landlock_abi())"`
  prints 0 when the fence can't be enforced.
- A workspace that contains `~/.vouch` is refused. Pick the project folder.
- If the program lives outside the system folders, add it with `--rx`. The error
  names the folder to add.

### Sidecar signs but verifier rejects

The sidecar's DID and the verifier's expected issuer don't match. Check:

```bash
curl http://localhost:8877/did
# Should match the `issuer` field in produced credentials
```

## "the issuer is a did:key that was not pinned or listed"

**What it means.** A did:key carries its own key, so anyone can make one. A
verifier given no key source accepts a did:key issuer only once you name it.

**Fix.** Any one of these:

- pass both of its public keys: `public_key=` and `mldsa_public_key=`
  (TypeScript: the key, then `{ mldsaPublicKey }`)
- use a policy that pins both keys under `trust.keys`
- for your own credential, use `AgentIdentity.load().verify(credential)`

Naming the DID alone (`trusted_root=[issuer_did]`) is not enough for a signed
call: a did:key holds only the Ed25519 key.

## Why is a signed call refused with "credential did not verify"?

Or with "no ML-DSA key to check the post-quantum proof with".

**What it means.** A signed call, grant, job card and robot credential carries
two signatures, Ed25519 and ML-DSA. A did:key name holds only the Ed25519 key,
so the checker is missing the second one.

**Fix.**

- In code: `vouch.verify(c, public_key=o.public_key_jwk, mldsa_public_key=o.signer.public_key_mldsa())`,
  where `o` is the signer.
- In Python rules: `Rules(...).trust_key(owner).trust_key(agent)`.
- In a policy file: `"trust": {"roots": [DID], "keys": {DID: {"ed25519": "...", "mldsa": "..."}}}`,
  with an entry for every signer. `vouch whoami --mldsa-key` prints the second key.
- For many agents (new in 5.1.0): pin the owner alone, and let its grants name
  the agents' keys. The agent runs `vouch whoami --keys > agent.txt`, and the
  owner runs `vouch delegate --to agent.txt ...` (in Python
  `owner.delegate(to=agent.agent_line, ...)`). With fifty agents of one company,
  the server is told that company's two keys and nothing else.
- For robots: `mldsa_keys={did: signer.public_key_mldsa_multikey()}`.
- A did:web agent needs nothing more.

On the command line, `vouch verify` accepts your own saved identities. For
another agent's did:key, ask it for a keys file, made where that agent is with
`vouch whoami --keys > agent.txt`, then run
`vouch verify credential.json --trust agent.txt`. The file names the DID and
both keys.

## Checking for leaked keys: vouch scan

**What it does.** `vouch scan <folder>` looks for a private key that should not
be there before you commit or share it. It finds a private JWK in JSON, YAML,
TOML or a settings file, the identity `vouch init` saves, a key file, a private
Multikey (`z3u2...`), the signing key `vouch git init` makes, post-quantum keys,
recovery shares and seed settings.

**The report is safe to share.** It never prints a key. Each finding gives the
kind, the file, the line and a short hash, with the key shown as `[hidden]`. A
key that looks typed, or a seed in a setting, gets no hash. A key in a file's
name is shown as `[hidden]` too, in any spelling.

**Exit status.** 0 when nothing was found, 1 when something at or above
`--exit-nonzero-on` was found, and 3 when nothing was found but a file or folder
could not be read. A link to a folder outside the scan is named but not
followed. To check that folder, run `vouch scan` on it.

The MCP signer's `scan` tool, the GitHub Action and the GitHub App give the same
answer.

## Performance

### Slow verification (> 100 ms per credential)

- did:web resolution on every call: the verifier caches resolved keys for 5
  minutes, so reuse one process, or pass the key (`public_key=`) or a
  `key_resolver`
- A shared Redis replay store adds one round trip per credential: run Redis
  close to the verifier
- Status lists fetched on every verification: reuse one `StatusListFetcher`
  (`vouch.net.fetch`), which caches for 300 seconds, and pass it as
  `status_fetch=fetcher.get`

### Slow signing

- The post-quantum profile (3 ms per credential) vs classical (50 µs): expected
- Cold start cost on first sign: later signs are faster
- KMS-backed signing has network round-trip time: about 30-50 ms per sign for
  AWS KMS in the same region

### Memory growth in long-running verifier

- The verifier's built-in replay store is in memory and holds at most 1,000,000
  live credentials. When it's full, it first drops expired entries, then refuses
  new credentials rather than forget a live one. For heavy traffic, use the
  shared Redis store
- The verifier's key cache holds at most 1,024 DIDs
- The status list cache holds at most `max_cache_entries` lists (1,024 by
  default) on `StatusListFetcher`

## Debugging tools

### Print the signing input (for signature debugging)

The `eddsa-jcs-2022` signing input is 64 bytes: the SHA-256 of the canonical
proof configuration, then the SHA-256 of the canonical credential without its
proof.


```python
from vouch import AgentIdentity
from vouch.crypto.data_integrity import hash_data

signed = AgentIdentity(persist=False).sign(action="read", target="docs", resource="reports/q3.txt")

# A signed call carries two proofs. This prints the input of the Ed25519 one.
ed25519 = next(p for p in signed["proof"] if p["cryptosuite"] == "eddsa-jcs-2022")
unsigned_proof = {k: v for k, v in ed25519.items() if k != "proofValue"}
print(hash_data(signed, unsigned_proof).hex())
```

`AgentIdentity` holds an identity and signs with it.

### Diff two implementations' output

```bash
python -c "import json,sys; from vouch.crypto.jcs import canonicalize; sys.stdout.buffer.write(canonicalize(json.load(sys.stdin)))" < credential.json > python.bin
node -e "const {canonicalize}=require('@vouch-protocol-official/sdk'); process.stdout.write(Buffer.from(canonicalize(JSON.parse(require('fs').readFileSync(0,'utf8')))))" < credential.json > ts.bin
cmp python.bin ts.bin
```

### Run the shared test vectors

```bash
pytest tests/test_proof_set_vector.py tests/test_hybrid_interop.py
```

## When to file an issue

- Cross-language verification fails on a credential you can share
- A supported integration (LangChain, CrewAI, etc.) errors
- A test vector fails every time on a clean checkout
- Documentation contradicts behavior

Repo: https://github.com/vouch-protocol/vouch/issues

## When to ask in Discord

- "How would you model X with Vouch?"
- "Is the Heartbeat Protocol overkill for my use case?"
- "Which KMS backend would you pick for Y?"

Discord: https://discord.gg/mMqx5cG9Y

## Which check failed

When a credential does not verify, the `help` says which check failed. For example: "This request has expired: the end time it was signed with has passed by this server's clock. Sign a new one for this call. It was valid until 2026-05-01T12:04:00Z."

A time is shown only when the signature checks out, because otherwise the time could have been changed. When the signature does not check out, the help says the request was changed after it was signed, or was not signed with this signer's key. Python, TypeScript and Go use the same words. The reasons, details and codes stay as they were.

The signed time is in code too: `window_time` on Python's `VerifyOutcome`, `windowTime` on TypeScript's `VerifyOutcome`, `WindowTime` on Go's `VerifyOutcome`, and `"windowTime"` in the core's decision and fetch-plan answers. It is the end time for an expired request, or the start time for one not valid yet, in UTC. It is empty when the signature does not check out. New in 5.0.0.

## The tool exists but is not allowed

If a caller can see a tool in the server's tool list and a call is refused for "no matching rule", the help says: "This tool exists, but the server's policy does not allow this identity to use it on this target. Ask the owner of this server whether it should be allowed."

A tool the list does not show the caller gets the same answer as a tool that does not exist, also when the call sends a `credential` argument. A call your code makes straight to the server object, such as `server.call_tool(...)` in a notebook, keeps the older help, because the server cannot tell which tools that caller may see. Connect a client to get the clearer words. The server's log tells its owner which policy file and action to change. `mcp-guard` for TypeScript does the same. New in 5.0.0.

## A private key file is refused

A private key file that other users can read or change is refused in Python, TypeScript and Go, on every system except Windows. The message shows the `chmod 600` that fixes it. In Kubernetes, set `defaultMode: 0440` on the Secret and `fsGroup` in the pod's `securityContext`. A link to a key file must belong to you or to root.
