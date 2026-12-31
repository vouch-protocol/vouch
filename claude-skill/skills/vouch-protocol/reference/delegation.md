# Delegation Chains Reference

A delegation chain proves who allowed an action, step by step: "the principal allowed the agent, the agent allowed the sub-agent, and the sub-agent took the action." A principal is whoever holds the authority to begin with, such as a person or a company.

Each step can only narrow what the step above it allowed. Think of a manager who gives a team member a spending card with a lower limit than their own. The team member can hand a helper an even lower one, never a higher one.

## When to use a delegation chain

- A person wants an AI agent to act on their behalf.
- An AI agent starts a sub-agent (a multi-agent flow), and the sub-agent acts.
- One organization's agent calls another organization's agent.
- Any time the audit answer to "who said this was OK?" matters more than the action itself.

## Start here: delegation with did:key (nothing hosted)

A did:key carries its own public key. So a whole chain can be issued and checked on machines that never talk to a server.

Each party runs `vouch init` once, on its own machine, and sends the others its DID (`vouch whoami` prints it). Then:

1. The company (the principal) grants the agent a narrow part of what it may do:

```bash
vouch delegate --to <agent DID> --action submit_claim --target claim:HC-001 --resource orders --valid-for 8h --out grant.json
```

The resource is a plain prefix, not a pattern. `--resource orders` covers `orders` and anything under it at a `/`, such as `orders/HC-001`, but not `ordersX`. Write `orders`, not `orders/**`.

In code a grant lasts 5 minutes unless you give `valid_seconds`; `vouch delegate` gives 1 hour unless you give `--valid-for`. For example, `--valid-for 8h` fits a work day and `--valid-for 30d` a month. The command prints when it ends. If the agent spends money, `--max-spend 100` says the most one action may spend.

A server can also limit how long a grant may last. With `"credential": {"maxGrantLifetime": "30d"}` (new in 5.0.0; not in 4.4.1) in its policy, a call is refused when any grant in its chain lasts longer than 30 days or has no end date, even when the last grant is short. The limit can be from `1m` to `400d`. Leave it out and a grant may last as long as its issuer chose.

2. The agent passes a narrower part on to a worker. `--parent` is the grant the agent holds. The file written is the grant chain for the worker:

```bash
vouch delegate --to <worker DID> --action submit_claim --target claim:HC-001 --resource orders/HC-001 --parent grant.json --out chain.json
```

3. The worker signs an action under that chain. A credential stays valid for five minutes unless you pass `--valid-for`:

```bash
vouch sign --json '{"action":"submit_claim","target":"claim:HC-001","resource":"orders/HC-001"}' --parent chain.json > action.json
```

4. The verifier names the company as the place a chain may start, once, and then checks:

```bash
vouch trust <company DID>
vouch verify action.json
```

Without the `vouch trust` line, the check is refused. The message says the chain's starting point is not trusted.

A worker that tries to sign for a resource outside its grant (here, `orders/HC-002`) is refused while signing. So is a worker whose grant was changed after the company signed it.

The same flow in one Python file, with three in-memory identities:


```python
import vouch
from vouch import AgentIdentity

company, agent, worker = AgentIdentity(persist=False), AgentIdentity(persist=False), AgentIdentity(persist=False)

grant = company.delegate(
    action="submit_claim", target="claim:HC-001", resource="orders", to=agent.did,
)
sub_grant = agent.delegate(
    action="submit_claim", target="claim:HC-001", resource="orders/HC-001",
    to=worker.did, parent_credential=grant,
)
chain = vouch.grant_chain(grant, sub_grant)   # a list of grants, root first

action = worker.sign(
    action="submit_claim", target="claim:HC-001", resource="orders/HC-001",
    parent_credential=chain,
)
# A did:key name holds only the Ed25519 key. The calls and grants carry a second
# (ML-DSA) signature, so give the verifier that key for every DID in the chain.
mldsa_keys = {who.did: who.signer.public_key_mldsa_multikey() for who in (company, agent, worker)}
ok, passport = vouch.verify(action, trusted_root=[company.did], mldsa_key_resolver=mldsa_keys.get)
print(ok, passport.issuer == worker.did)   # True True
```

`AgentIdentity` holds an identity and signs with it.

A verifier accepts a credential once. So a second `vouch.verify(action, ...)` of the same credential returns `(False, None)`. In a demo, pass `replay_store=False` to check it again.

The rest of this page covers the credential format, the DIDs that need a DID document (did:web), and every check the verifier makes.

## Structure

The action credential carries an optional `delegationChain` array:

```json
{
    "type": ["VerifiableCredential", "VouchCredential"],
    "issuer": "did:web:sub.example.com",
    "credentialSubject": {
        "id": "did:web:sub.example.com",
        "intent": { "action": "submit_claim", "target": "claim:HC-001", "resource": "..." },
        "delegationChain": [
            {
                "issuer": "did:web:cfo.example.com",
                "subject": "did:web:agent.example.com",
                "intent": { "action": "submit_claim", "target": "claim:HC-001", "resource": "orders" },
                "validFrom": "...",
                "validUntil": "...",
                "parentCredential": { "...": "the signed grant this link came from" },
                "parentProofValue": null
            },
            {
                "issuer": "did:web:agent.example.com",
                "subject": "did:web:sub.example.com",
                "intent": { "action": "submit_claim", "target": "claim:HC-001", "resource": "orders/HC-001" },
                "validFrom": "...",
                "validUntil": "...",
                "parentCredential": { "...": "the signed grant this link came from" },
                "parentProofValue": "z..."
            }
        ]
    },
    "proof": {...}
}
```

Each link records:

- the issuer,
- the subject (the next one in the chain),
- the intent scope being handed on,
- the validity window,
- the signed grant it came from (`parentCredential`),
- the proof value of the parent link, which ties the chain together cryptographically.

A verifier reads each link's scope from its signed grant, never from the link's own unsigned fields.

### Flat form: grant digests and grant chains

A grant made by a delegatee (a sub-grant) doesn't copy the chain above it. Instead it names its direct parent grant by a digest (a fingerprint), in `credentialSubject.parentGrantDigest`:

```json
"credentialSubject": {
    "intent": { "action": "submit_claim", "target": "claim:HC-001",
                "resource": "orders/HC-001", "delegatee": "did:web:sub.example.com" },
    "parentGrantDigest": "u..."
}
```

The digest is `"u"` plus the base64url (no padding) of the bytes `0x12 0x20` and the SHA-256 of the JCS form of the whole parent grant, proof included. It's compared as an exact string.

The agent that receives a sub-grant is handed the **grant chain**: a list of grants, root first.

A credential signed under a grant chain carries one link per grant in `delegationChain`. So the chain grows by one grant per step, and every grant is tied to its exact parent.

Chains built the older nested way (a grant that embeds its own chain) still verify.

## Construction (one line)

The one-line path uses `vouch.delegate` on the principal side and a `parent_credential=` argument on the agent side. The agent's tools are then chained under the grant automatically.

The protocol makes sure each link can only narrow the authority, never widen it. Name the delegate with `to=` (its DID). A child credential can only be issued by the delegate the grant names.

```python
import vouch

# Principal grants narrow authority in one call.
grant = vouch.delegate(
    action="submit_claim", target="claim:HC-001", resource="orders",
    to="did:web:agent.example.com", signer=principal_signer,
)

# Every action the agent signs is chained under the grant.
agent.tools = vouch.sign_tools(
    [submit_claim], parent_credential=grant,
    action="submit_claim", target="claim:HC-001", resource="orders/{claim_id}",
)
```

`parent_credential=` also works on `@signed` and `sign_intent`.

**No change to the agent's code.** Save the grant in a file and name the file in the agent's environment:

```bash
VOUCH_GRANT=grant.json python3 agent.py
```

Every call this agent signs is now signed under that grant. A call the grant doesn't cover is refused, and the tool doesn't run.

- Each tool says what a call acts on, as it does under `parent_credential=`: `resource="orders/{claim_id}"`. When a tool doesn't, its call is refused, and the refusal shows the `resource=` to write.
- It works with every wrapper that signs a tool's calls, `sign_intent`, `agent.sign`, `vouch.sign`, the `vouch sign` command, the MCP signer and the sidecar. In TypeScript it works with `agent.sign`, `sign`, `signAiSdkTools` and `signMastraTools`. The low-level `Signer` signs only what you hand it, and so do the helpers that sign a model or an agent card.
- The file is read again for each call, so you can swap the grant without a restart. While the file is missing, damaged or out of date, every call is refused.
- When the agent hands part of its permission on, it gets the whole chain back, ready to give to the helper. This goes for `vouch delegate`, `vouch.delegate`, `agent.delegate`, the MCP signer and the sidecar.
- A grant given in code (`parent_credential=`) comes first. On the command line, `--parent FILE` uses another grant, and `--no-parent` signs without one.
- While it's set, a request to the MCP signer or the sidecar can't bring a grant of its own. So a model can't swap the grant you chose for a wider one.
- It counts for the agent this program runs as. If the same program also signs as another agent, that one doesn't use it, and the log says so once. A program that starts with a grant file nobody can read signs nothing, as any agent.

To pass part of a grant you hold on to another agent:

1. Give the grant (or the grant chain you were handed) as `parent_credential=`.
2. Hand the delegatee the grant chain.

```python
# agent_signer is the agent's own Signer, the delegate that `grant` names.
sub = vouch.delegate(
    action="submit_claim", target="claim:HC-001", resource="orders/HC-001",
    to="did:web:sub.example.com", signer=agent_signer, parent_credential=grant,
)
handoff = vouch.grant_chain(grant, sub)   # a list of grants, root first
# On the sub-agent, with its own identity:
sub_tools = vouch.sign_tools(
    [submit_claim], parent_credential=handoff,
    action="submit_claim", target="claim:HC-001", resource="orders/{claim_id}",
)
```

In other places:

- `AgentIdentity.delegate(..., parent_credential=...)` does the same on an `AgentIdentity`.
- In TypeScript, use `grantChain(parent, grant)` and the `parentCredential` option (a grant or an array).
- In Go, a single root grant goes in `SignOptions.ParentCredential`, and a grant chain (from `GrantChain`) goes in `SignOptions.ParentChain`. Set one of them, never both.

## Construction (lower level)

To build a chain yourself, sign each credential under its parent.

- Signed under `parent_credential`, a credential gets one delegation link per grant in the chain.
- A new grant (its intent names a `delegatee`) carries `parentGrantDigest` instead.
- `Signer.sign` issues a child only for the delegate the grant names (its `delegatee`), and only within the grant. No link may go broader than its parent on action, target, resource, time, rate, or policy.
- The verifier checks the same rule again.
- There's no fixed chain-depth limit.

```python
from vouch import Signer, generate_identity

# Principal grants to the agent.
principal_signer = Signer.from_keypair(generate_identity("cfo.example.com"))
delegation_to_agent = principal_signer.sign(
    intent={"action": "submit_claim", "target": "claim:HC-001", "resource": "orders",
            "delegatee": "did:web:agent.example.com"},
    valid_seconds=86400,  # 24h
)

# Agent narrows and re-delegates to a sub-agent.
agent_signer = Signer.from_keypair(generate_identity("agent.example.com"))
delegation_to_sub = agent_signer.sign(
    intent={"action": "submit_claim", "target": "claim:HC-001", "resource": "orders/HC-001",
            "delegatee": "did:web:sub.example.com"},
    parent_credential=delegation_to_agent,
    valid_seconds=3600,
)

# The sub-agent is handed the grant chain: a list of grants, root first.
from vouch import grant_chain
chain = grant_chain(delegation_to_agent, delegation_to_sub)

# Sub-agent signs the action under the chain.
sub_signer = Signer.from_keypair(generate_identity("sub.example.com"))
action = sub_signer.sign(
    intent={"action": "submit_claim", "target": "claim:HC-001", "resource": "orders/HC-001"},
    parent_credential=chain,
    valid_seconds=300,
)
```

A sub-grant handed on alone is refused at signing: "this grant names a parent grant; pass the whole grant chain (a list, root first)". A single root grant (the first grant in a chain) can still be passed alone.

### The signer checks the grant first

Before it signs, the signer checks the signature of every grant above it. A grant that was changed is refused: "Delegation refused: the parent grant's signature does not verify". There is nothing to turn on.

Signing never opens a connection, so the check uses the keys at hand:

- A did:key grant's Ed25519 proof is always checked, because the DID is that key. Its ML-DSA proof is checked when the policy pins that key too.
- A did:web or did:webvh grant is checked when the policy pins its issuer's key (`trust.keys`), or when you pass `key_resolver=` or `documents=` to the signer (`keyResolver` or `documents` in TypeScript, `GrantKeys` in Go).
- For any other grant, the signer signs and says which signature it could not check. Whoever receives the call checks it.

### Check a grant, or a whole chain

`vouch verify` reads a grant, and a grant chain as `vouch delegate --parent` writes it:

```bash
vouch verify grant.json
vouch verify chain.json
```

It says in words what each grant lets whom do, and until when. When you don't trust who gave the first one, it prints the command to run if you do.

A sub-grant handed over alone only proves who signed it. To learn whether it comes from a root you trust, check the whole chain. In code, pass `as_grant=True` to `vouch.verify` (`asGrant: true` in TypeScript, `WithGrantRole()` in Go) for a grant that names no target. With a policy (`policy=`), `vouch.verify` accepts a grant only when you pass `as_grant=True`, whether it names a target or not: a grant is never the credential for a call. The policy then checks who signed the grant. When it has rules and names its `target`, the grant must name that same target, or no target. Rules that allow nothing refuse every grant. Its rules apply to each call made under it. The `parentGrantDigest` of a sub-grant comes back in the passport as `parent_grant_digest`.

From the command line, `vouch delegate` writes the grant or the chain to hand on. A resource covers everything under it, so write `--resource reports`. The command refuses `reports/**` and `./reports`, which would cover nothing, and prints what to type instead.

Here:

1. The sub-agent runs the first line, with the chain it was handed.
2. The worker signs under the result with the second.

The action is written out as JSON, so the target and resource stay inside the grant:

```bash
vouch delegate --to did:web:worker.example.com --action submit_claim --target claim:HC-001 --resource orders/HC-001/notes --parent chain.json --out worker-chain.json
vouch sign --json '{"action":"submit_claim","target":"claim:HC-001","resource":"orders/HC-001/notes"}' --parent worker-chain.json
```

## Replica grants (copies of an agent)

When one agent runs as many copies, give each copy its own DID. One DID can hold only one live heartbeat session, and two copies on one DID look like a stolen key.

The agent signs each copy a replica grant. It is an ordinary grant that names the copy as delegatee and carries `replicaOf`, the agent's own DID. The copy signs its calls with that grant as `parent_credential`. A grant lasts one day unless you set another length.

```python
from vouch.delegation.replica import issue_replica_identity

# agent_signer is the agent's own Signer.
copy, grant = issue_replica_identity(
    agent_signer, action="read", target="shop", resource="https://shop.example.com/orders"
)
call = copy.sign(
    intent={"action": "read", "target": "shop", "resource": "https://shop.example.com/orders/17"},
    parent_credential=grant,
)
```

- The copy can never do more than the grant. The signer refuses, with "Delegation violates the non-expansion rule" or "resource-narrowing rule".
- A copy cannot hand its permission on. A signer refuses to sign a grant under a replica grant, and every verifier refuses such a chain with `replica_chain_too_long`. Issue grants from the original agent instead.
- One copy can be cut off alone: revoke that copy's DID or its grant (`vouch revoke <copy DID>` at a server). Or give the grant a `credential_status` entry when issuing it, and revoke it on your status list. The other copies keep working.

In TypeScript it is `issueReplicaIdentity(agent, {action, target, resource})`. See "Language SDKs" for the other languages.

## Verification

A chain has to start somewhere you trust, so you name that starting point. A bare domain means its did:web. A did:webvh root is always the exact DID, SCID included:

```python
import vouch

ok, passport = vouch.verify(action, trusted_root=["cfo.example.com"])
```

Or save it once, and every later check uses it:

```bash
vouch trust cfo.example.com
vouch verify credential.json
```

Where the trusted roots come from:

- `vouch trust` writes the root into `trust.roots` of the policy in use: the file `VOUCH_POLICY` names, then `./vouch-policy.json`, then your own `~/.vouch/policy.json` (or `$VOUCH_DIR/policy.json`). It prints the file it changed. `--policy FILE` names another.
- The Python and TypeScript libraries read only what you hand them. Pass `trusted_root=` (TypeScript `trustedRoot`, Go `WithTrustedRoot`), or a policy with `trust.roots` (`vouch.verify(action, policy="vouch-policy.json")`).
- Services keep `trust.roots` in their `vouch-policy.json`.
- `vouch verify` also takes `--trust ROOT` and `--policy FILE`. It uses a policy the way a server does: the keys the policy pins, the proofs it requires, its limits on a call and on a grant, its rules for a call, the status-list age of the rule's tier, the checks `vouch.verify` makes on a grant with `as_grant=True` (on each grant of a grant chain too), and look-ups only where `network` lets them go. The policy in your home folder sets no limits or rules on a call.

A credential that carries a chain and finds no trusted roots is refused. The message names the chain's root, and the help says what to do next. If you are the caller, get a chain that starts with someone the server trusts. Only the server's owner decides, on purpose, to add a root. A credential with no chain needs no roots.

A guard (`vouch.guard.Guard`) applies the same idea from the policy file. With `trust.roots` set:

- an unlisted issuer that holds a delegation chain from a root is accepted within its grant,
- a credential with no chain is accepted only from a root itself.

The same idea in the other SDKs:

```ts
const result = await verify(credential, key, { trustedRoot: ['yourcompany.com'] });
```

```go
ok, passport, err := signer.VerifyWith(cred, signer.WithTrustedRoot("yourcompany.com"))
```

Grant issuers' keys come from any of these:

- did:key,
- their did:web DID documents,
- the latest state of their did:webvh logs,
- a `trusted_root` map (`{did: public key}`),
- a `key_resolver` (`did -> key`).

To check a did:web chain with nothing hosted, give the verifier the key of every DID in the chain, the signer included:

```python
import vouch
from vouch import AgentIdentity

# Three did:web identities, checked here with nothing hosted.
company = AgentIdentity("company.example", persist=False)
agent = AgentIdentity("agent.example", persist=False)
worker = AgentIdentity("worker.example", persist=False)

grant = company.delegate(
    action="submit_claim", target="claim:HC-001", resource="orders", to=agent.did,
)
sub_grant = agent.delegate(
    action="submit_claim", target="claim:HC-001", resource="orders/HC-001",
    to=worker.did, parent_credential=grant,
)
action = worker.sign(
    action="submit_claim", target="claim:HC-001", resource="orders/HC-001",
    parent_credential=vouch.grant_chain(grant, sub_grant),
)

# The key of every DID in the chain, the signer (worker) included.
keys = {
    company.did: company.public_key_jwk,
    agent.did: agent.public_key_jwk,
    worker.did: worker.public_key_jwk,
}
# The ML-DSA key of every DID too, because each step carries both proofs.
mldsa = {a.did: a.signer.public_key_mldsa() for a in (company, agent, worker)}
ok, passport = vouch.verify(
    action,
    trusted_root=[company.did],   # where the chain may start
    key_resolver=keys.get,         # did -> Ed25519 key
    mldsa_key_resolver=mldsa.get,  # did -> ML-DSA key
)
print(ok)   # True
```

The `trusted_root` map form (`trusted_root=keys`) works too, when it lists every DID in the chain, the signer included. But every DID in that map also becomes a trusted starting point. So the `key_resolver` form above, with `trusted_root` naming the root alone, is the narrower choice.

Before any signature is checked:

- A chain larger than 1 MiB is refused.
- The trusted starting points must be known.
- Every grant must be bound to the grant before it. The first grant is a root grant. Each later grant carries the digest of the one above it (or, in the older nested form, embeds a chain equal to the links before it).
- A grant that isn't bound is refused with `delegation_parent_mismatch`, before any key is looked up.

Then the verifier checks each link:

1. Signature: the signed grant (`parentCredential`) carries a valid proof made by the link's issuer
2. Delegatee: the grant names a delegate, and that delegate is the link's subject
3. Currency: the grant is inside its validity window
4. Chain integrity: each link's subject is the next link's issuer, and the last link's subject is the credential's issuer
5. Starting point: the first grant was issued by one of the trusted roots
6. Non-expansion: no step is broader than the one before it on action, target, resource, time, rate, or policy

When the caller requires the post-quantum profile, or a grant issuer's DID document publishes an ML-DSA-44 key, every grant must carry a valid proof set.

If any check fails, the whole action credential is rejected with a specific reason (`delegation_signature_invalid`, `delegation_subject_mismatch`, `delegation_expired`, `scope_exceeds_parent:<dimension>`, etc.). The answer also has a fixed `code` that your program can match on, for example `scope_exceeds_parent`. The list of codes is in the Troubleshooting Reference, under "Reading a refusal".

The same check is available directly as `vouch.verifier.verify_delegation_chain`. The TypeScript SDK, the Go sidecar, and the Rust core apply the same rules.

## Narrowing rules

A child keeps its parent's scope or narrows it, one dimension at a time. A dimension a link leaves out is inherited from its parent.

- **Action and target**: a string or a list of strings. The child's set must sit inside the parent's. `"*"` is an ordinary string here, not a wildcard.
- **Resource**: the child's resource is the parent's, or extends it at a `/`.
  - Parent `orders` covers `orders/HC-001`.
  - Parent `orders/HC-001` doesn't cover its sibling `orders/HC-002`.
  - `orders/*` is a literal name, so it doesn't cover `orders/HC-001` either.
  - A child resource with a `.` or `..` segment (also when written `%2e`), a backslash, `%2F`, `%5C` or a control character is refused. That's because a server that tidies up the URL could land outside the parent's resource.
- **Time**: the child's window sits inside the parent's.
- **Rate**: the child can never allow a burst the parent forbids. With the parent at `pl` per `pw` and the child at `cl` per `cw`, the child needs `cl <= pl` and `cl * ceil(pw / cw) <= pl`. Under 10 an hour, 240 a day and 1 a minute are refused, while 2 every 12 minutes and 10 a day are allowed.
- **Policy**: see "Numeric policy limits" below.

A link that writes a dimension as `null`, or with the wrong type, is refused. So nobody can erase a limit. A malformed limit in the parent refuses the step too.

## Trusted starting points

The trusted roots are the DIDs a chain may start from. The first grant must be issued by one of them. This stops someone from signing their own "principal" grant.

`verify_delegation_chain` reports a chain that starts elsewhere as `untrusted_principal`. `vouch.verify` refuses it with "the chain's starting point is not trusted".

## Numeric policy limits

Policy limits narrow by name:

- A `max` limit (`maxSpend`, `max_calls`, or just `max`) can only be lowered by a sub-delegation. The name is `max` followed by a capital letter, a digit, `_` or nothing.
- A `min` limit (`minScore`, `min_age`, or just `min`) can only be raised, by the same naming rule.
- Every other numeric limit, such as `minutesPerDay` or `maximumSpend`, is carried unchanged.
- If the policy names a `currency`, every amount under it states the same `intent.currency`. A missing or different one is refused (`currency_mismatch`). When you sign an amount without a currency, for example with `amount=`, the signer adds the grant's currency for you, and a sub-grant's `maxSpend` keeps it too. A call that breaks another limit first, such as an action the grant does not allow, is refused for that limit.

`policy.maxSpend` caps the `amount` of every action under the grant. Set it with `vouch delegate --max-spend 100`, `max_spend=100` in Python or `maxSpend: 100` in TypeScript. A dimension a link leaves out is inherited from its parent, so a later link is held to it.

## Chain length and verifier budgets

There's no fixed chain-depth limit. A chain is limited by its scope, never by the number of links.

A chain in the flat form grows by one grant per step, so long chains stay small. To keep verification cheap, a chain whose encoded size passes 1 MiB is refused before any signature is checked (`verifier_budget_exceeded`).

A caller can set its own budget too, such as `max_depth=`.

## Common errors

- **`delegation_link_tampered`**: a link's `parentProofValue` doesn't match its signed grant. Usually the chain was put back together out of order.
- **`delegation_parent_mismatch`**: a grant isn't bound to the grant before it. Either its `parentGrantDigest` doesn't match, or the first grant isn't a root grant, or an older nested grant embeds a chain that differs from the links before it. Hand the delegatee the grant chain that was built with the grant.
- **`delegation_cycle`**: the chain comes back to a signer it already passed through (A to B and back to A). Each signer may appear in a chain once. Signers also refuse to issue a grant that would make such a loop, including a grant to themselves.
- **`malformed_delegation`**: a link has no `parentProofValue`, or a binding field has the wrong type. That's a `parentGrantDigest` that isn't a string, a `delegationChain` that isn't a list, a digest together with a non-empty `delegationChain`, or a grant that can't be put in JCS form.
- **`scope_exceeds_parent:<dimension>`**: a child link tried to go beyond its parent on action, target, resource, time, rate, or policy.
- **`delegation_subject_mismatch`**: the grant names a different delegate than the link's subject. Issue grants with `to=<delegate DID>`.
- **`verifier_budget_exceeded`**: the chain is larger than 1 MiB, or passes a budget the caller set.
- **`untrusted_principal`** ("the chain's starting point is not trusted"): the chain doesn't start at one of the trusted roots, or none were given. A caller gets a chain from a root the server trusts. A server owner who decides to trust the root passes `trusted_root=`, or runs `vouch trust` with the chain's root DID.
- **`delegation_signature_invalid`**: a delegation link's signature failed verification. Usually a key rotation or a DID Doc cache miss.

## Common patterns

### Single principal, single agent
The most common case. One delegation link plus the agent's action credential. Two credentials in total.

### Single principal, agent + sub-agent
Three credentials in the chain: principal -> agent -> sub-agent, plus the sub-agent's action credential.

### Cross-organization delegation
Org A's principal delegates to its agent, and the agent calls Org B's agent endpoint. Org B verifies the chain against its trusted roots, which must include Org A's principal DID.

### Time-bounded delegation
Set `validUntil` on the delegation link to the expiry you want. Even if the agent's keys are stolen later, the delegation can't be used after it expires.

### Single-use delegation
Set a short `validUntil` on the grant. Vouch Protocol remembers every short-lived credential it accepts until it expires, so it can never be used twice.

If you run more than one server, give them one shared store. Pass it as `replay_store=` (`vouch.replay.RedisReplayStore`).

## End every grant an agent holds, at once (grant epochs)

A grant can carry a number, `intent.delegateeEpoch`. Raise the agent's number and every grant with the old number stops working.

Example: a worker agent has three grants, all with the number 0. The authority publishes the worker's next state with the number 1. A guard that has heard of it refuses all three.

- Python, TypeScript and Go check this.
- A guard checks it when you give it the epochs (`Guard(policy, epochs=...)` in Python, `GuardOptions.epochs` in TypeScript, `WithGuardEpochs` in Go), or an authority source that serves them.
- The match is exact. A grant behind the number has ended. A grant ahead of it waits until the guard hears the new number.
- Publish the new number to every guard first, and only then give grants with it.
- A guard that has not heard the new number still accepts old grants until they end.
- Once a guard checks numbers, it also refuses a grant with no number, and an agent whose number it has not heard. So publish the first number, and put it in every grant, before you turn this on.

## What a credential and a chain must hold

A verifier refuses a credential that leaves out any of these: the Vouch Protocol context in `@context`, a DID in `credentialSubject.id`, `intent.action`, `intent.target` and `proof.created`. Every call Vouch Protocol signs has them already.

- `intent.action` and `intent.target` are text, or a list of texts, and never empty.
- Only a grant may leave the target out, and only where it is checked as a grant.
- Every link in a chain holds `parentProofValue`, `validFrom`, `validUntil`, an `intent` with its `resource`, and the whole signed grant. Anything less is `malformed_delegation`.
- Nobody may be in a chain twice. That is refused as `delegation_cycle`.

## What you cannot put in a grant, and who a "*" rule is for

- `vouch delegate` refuses `*` as an action or a resource, because a grant names what it covers. It refuses `reports/**` too, and prints what to type instead.
- A rule for `"*"` in a policy is for the callers you trust. The sidecar and the MCP signer sign by it only when `trust` accepts their own DID, or under a grant that starts at a root in `trust.roots`. Otherwise run `vouch policy init --signer --action ACTION` to write a rule for your signer.
- When the operator sets `VOUCH_GRANT`, a request to the MCP signer or the sidecar cannot bring a grant of its own. Leave `parent` or `parentCredential` out.

## Read and check a grant before using it

`vouch verify grant.json` reads a grant, or a chain of grants, and says in words who lets whom do what, until when, and whether you trust who gave it. When you do not, it shows the command to run. `vouch verify --policy FILE` gives the same answer a server with that policy gives.

To check only the signatures, without signing:

```python
from vouch.delegation.grants import check_parent_grants

check = check_parent_grants(grant)   # one grant, or a chain with the root first
# {"refusal": None, "unchecked": []}
```

```typescript
const { refusal, unchecked } = await checkParentGrants(grant);
```

Signing runs this check by itself, so call it only to look first. Nothing is fetched. A `did:key` grant is always checked. For other issuers, pass their key or DID document (`key_resolver` or `documents` in Python, `keyResolver` or `documents` in TypeScript, `GrantKeys` in Go). Names: Go `signer.CheckParentGrants`, Rust `check_parent_grants_json`, C++ `check_parent_grants`, .NET `Vouch.CheckParentGrants`, Java and Swift `Vouch.checkParentGrants`. The Rust, C++, .NET, Java and Swift calls take a JSON request with `parentCredential` and `now`.

## Ending grants by epoch in code

```python
from vouch.guard import Guard
from vouch.status.authority import AuthorityEpochs

# Pin both keys of the authority: Ed25519 and ML-DSA.
epochs = AuthorityEpochs({authority_did: {"ed25519": authority_key, "mldsa": authority_mldsa_key}})
guard = Guard(rules, epochs=epochs)
epochs.publish(signed_state)
```

```typescript
// Both keys of the authority here too.
const epochs = new AuthorityEpochs({ [authorityDid]: { ed25519: authorityKey, mldsa: authorityMldsaKey } });
const guard = new Guard(rules, { epochs });
```

Go uses `WithGuardEpochs`. Publish the new number to every guard first, then give grants with it.
