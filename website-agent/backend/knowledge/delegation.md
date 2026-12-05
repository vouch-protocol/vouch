# Delegation Chains Reference

A delegation chain proves "principal authorized agent, agent authorized
sub-agent, sub-agent took the action." Each link narrows scope.

## When to use a delegation chain

- A human principal wants to authorize an AI agent to act on their behalf
- An AI agent spawns a sub-agent (multi-agent flow) and the sub-agent acts
- Cross-organization workflows where one org's agent invokes another org's agent
- Any time the audit answer to "who said this was OK?" matters more than
  the action itself

## Start here: delegation with did:key (nothing hosted)

A did:key carries its own public key, so a whole chain can be issued and
checked on machines that never talk to a server. Each party runs `vouch init`
once, on its own machine, and sends the others its DID (`vouch whoami` prints
it).

The company (the principal) grants the agent a narrow part of what it may do:

```bash
vouch delegate --to <agent DID> --action submit_claim --target claim:HC-001 --resource orders --valid-for 8h --out grant.json
```

The resource is a plain prefix, not a pattern. `--resource orders` covers
`orders` and anything under it at a `/`, such as `orders/HC-001`, but not
`ordersX`. Write `orders`, not `orders/**`.

The agent passes a narrower part on to a worker. `--parent` is the grant the
agent holds, and the file written is the grant chain for the worker:

```bash
vouch delegate --to <worker DID> --action submit_claim --target claim:HC-001 --resource orders/HC-001 --parent grant.json --out chain.json
```

The worker signs an action under that chain. A credential stays valid for five
minutes unless you pass `--valid-for`:

```bash
vouch sign --json '{"action":"submit_claim","target":"claim:HC-001","resource":"orders/HC-001"}' --parent chain.json > action.json
```

The verifier names the company as the place a chain may start, once, and then
checks:

```bash
vouch trust <company DID>
vouch verify action.json
```

Without the `vouch trust` line the check is refused and the message says the
chain's starting point is not trusted. A worker that tries to sign for a
resource outside its grant (here, `orders/HC-002`) is refused while signing.

The same flow in one Python file, with three in-memory identities:

```python
import vouch
from vouch import Agent

company, agent, worker = Agent(persist=False), Agent(persist=False), Agent(persist=False)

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
ok, passport = vouch.verify(action, trusted_roots=[company.did])
print(ok, passport.iss == worker.did)   # True True
```

A verifier accepts a credential once, so a second `vouch.verify(action, ...)`
of the same credential returns `(False, None)`. In a demo, pass
`replay_store=False` to check it again.

The rest of this page covers the credential format, the DIDs that need a DID
document (did:web), and every check the verifier makes.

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

Each link records: issuer, subject (the next entity in the chain), the
intent scope being delegated, validity window, the signed grant it came
from (`parentCredential`), and the proof value of the parent link (binding
the chain cryptographically). A verifier reads each link's scope from its
signed grant, never from the link's own unsigned fields.

### Flat form: grant digests and grant chains

A grant made by a delegatee (a sub-grant) does not copy the chain above it.
It names its direct parent grant by a digest, in
`credentialSubject.parentGrantDigest`:

```json
"credentialSubject": {
    "intent": { "action": "submit_claim", "target": "claim:HC-001",
                "resource": "orders/HC-001", "delegatee": "did:web:sub.example.com" },
    "parentGrantDigest": "u..."
}
```

The digest is `"u"` plus the base64url (no padding) of the bytes `0x12 0x20`
and the SHA-256 of the JCS form of the whole parent grant, proof included. It
is compared as an exact string. The agent that receives a sub-grant is handed
the **grant chain**: a list of grants, root first. A credential signed under a
grant chain carries one link per grant in `delegationChain`, so the chain grows
by one grant per step and every grant is tied to its exact parent.
Chains built the older nested way (a grant that embeds its own chain) still
verify.

## Construction (one line)

The one-line path uses `vouch.delegate` on the principal side and a `parent=`
argument on the agent side. The agent's tools are then chained under the grant
automatically, and the protocol enforces that each link can only narrow the
authority, never widen it. Name the delegate with `to=` (its DID); a child
credential can only be issued by the delegate the grant names.

```python
import vouch

# Principal grants narrow authority in one call.
grant = vouch.delegate(
    action="submit_claim", target="claim:HC-001", resource="orders",
    to="did:web:agent.example.com", signer=principal_signer,
)

# Every action the agent signs is chained under the grant.
agent.tools = vouch.sign_tools(
    [submit_claim], parent=grant,
    action="submit_claim", target="claim:HC-001", resource="orders/{claim_id}",
)
```

`parent=` also works on `@signed` and `sign_intent`.

To pass part of a grant you hold on to another agent, give it (or the grant
chain you were handed) as `parent=`, then hand the delegatee the grant chain:

```python
# agent_signer is the agent's own Signer, the delegate that `grant` names.
sub = vouch.delegate(
    action="submit_claim", target="claim:HC-001", resource="orders/HC-001",
    to="did:web:sub.example.com", signer=agent_signer, parent=grant,
)
handoff = vouch.grant_chain(grant, sub)   # a list of grants, root first
# On the sub-agent, with its own identity:
sub_tools = vouch.sign_tools(
    [submit_claim], parent=handoff,
    action="submit_claim", target="claim:HC-001", resource="orders/{claim_id}",
)
```

`Agent.delegate(..., parent_credential=...)` does the same on an `Agent`. In
TypeScript use `grantChain(parent, grant)` and the `parentCredential` option
(a grant or an array). In Go, a single root grant goes in
`SignOptions.ParentCredential` and a grant chain (from `GrantChain`) goes in
`SignOptions.ParentChain`; set one of them, never both.

## Construction (lower level)

To build a chain explicitly, sign each credential under its parent. Signed under `parent_credential`, a credential gets one delegation link per grant in the chain. A new grant (its intent names a `delegatee`) carries `parentGrantDigest` instead. `Signer.sign` issues a
child only for the delegate the grant names (its `delegatee`), and only within
the grant: no link may broaden its parent on action, target, resource, time,
rate, or policy. The verifier checks the same rule again. There is no fixed
chain-depth limit.

```python
from vouch import Signer

# Principal grants to the agent.
principal_signer = Signer(private_key=principal_priv_jwk, did="did:web:cfo.example.com")
delegation_to_agent = principal_signer.sign(
    intent={"action": "submit_claim", "target": "claim:HC-001", "resource": "orders",
            "delegatee": "did:web:agent.example.com"},
    valid_seconds=86400,  # 24h
)

# Agent narrows and re-delegates to a sub-agent.
agent_signer = Signer(private_key=agent_priv_jwk, did="did:web:agent.example.com")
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
sub_signer = Signer(private_key=sub_priv_jwk, did="did:web:sub.example.com")
action = sub_signer.sign(
    intent={"action": "submit_claim", "target": "claim:HC-001", "resource": "orders/HC-001"},
    parent_credential=chain,
    valid_seconds=300,
)
```

A sub-grant handed on alone is refused at signing: "this grant names a parent
grant; pass the whole grant chain (a list, root first)". A single root grant
(the first grant in a chain) can still be passed alone.

A sub-grant checked on its own, with `vouch verify` or `vouch.verify`, passes
its signature and window checks, and its `parentGrantDigest` is returned in the
passport as `parent_grant_digest` (the CLI also prints "This is a sub-grant:
verify it with its grant chain."). Whether it was made under a trusted chain is
checked with its grant chain: verify a credential signed under it, or present the
chain as a fleet.

From the command line, `vouch delegate` writes the grant or the chain to hand
on. Here the sub-agent runs the first line with the chain it was handed, and
the worker signs under the result with the second. The action is written out as
JSON so the target and resource stay inside the grant:

```bash
vouch delegate --to did:web:worker.example.com --action submit_claim --target claim:HC-001 --resource orders/HC-001/notes --parent chain.json --out worker-chain.json
vouch sign --json '{"action":"submit_claim","target":"claim:HC-001","resource":"orders/HC-001/notes"}' --parent worker-chain.json
```

## Verification

A chain has to start somewhere you trust, so you name that starting point.
A bare domain means its did:web, and a did:webvh root is always the exact DID, SCID included:

```python
import vouch

ok, passport = vouch.verify(action, trusted_roots=["cfo.example.com"])
```

Or save it once, and every later check uses it:

```bash
vouch trust cfo.example.com
vouch verify credential.json
```

`vouch trust` writes the root into `trust.roots` of `~/.vouch/policy.json`
(or `$VOUCH_DIR/policy.json`), and the command-line tools read it. The Python
and TypeScript libraries read only what you hand them: pass `trusted_roots=`, or
a policy with `trust.roots` (`vouch.verify(action, policy="vouch-policy.json")`).
Services keep `trust.roots` in their `vouch-policy.json`. `vouch verify` also
takes `--trust ROOT` and `--policy FILE`. A credential that carries a chain and
finds no trusted roots is refused, and the message names the chain's root and
the `vouch trust` command that fixes it. A credential with no chain needs no
roots.

A guard (`vouch.guard.Guard`) applies the same idea from the policy file: with
`trust.roots` set, an unlisted issuer that holds a delegation chain from a root
is accepted within its grant, and a credential with no chain is accepted only
from a root itself.

The same idea in the other SDKs:

```ts
const result = await verify(credential, key, { trustedRoots: ['yourcompany.com'] });
```

```go
ok, passport, err := signer.VerifyWith(cred, signer.WithTrustedRoots("yourcompany.com"))
```

Grant issuers' keys come from did:key, from their did:web DID documents, from
the latest state of their did:webvh logs, from a `trusted_roots` map (`{did: public key}`), or from a `key_resolver`
(`did -> key`). To check a did:web chain with nothing hosted, give the
verifier the key of every DID in the chain, the signer included:

```python
import vouch
from vouch import Agent

# Three did:web identities, checked here with nothing hosted.
company = Agent("company.example", persist=False)
agent = Agent("agent.example", persist=False)
worker = Agent("worker.example", persist=False)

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
ok, passport = vouch.verify(
    action,
    trusted_roots=[company.did],   # where the chain may start
    key_resolver=keys.get,         # did -> key
)
print(ok)   # True
```

The `trusted_roots` map form (`trusted_roots=keys`) works too when it lists
every DID in the chain, the signer included. Every DID in that map is also a
trusted starting point, so the `key_resolver` form above, with
`trusted_roots` naming the root alone, is the narrower choice.

Before any signature is checked, a chain larger than 1 MiB is refused, and the
trusted starting points must be known. The verifier also checks that every
grant is bound to the grant before it: the first grant is a root grant, and
each later grant carries the digest of the one above it (or, in the older
nested form, embeds a chain equal to the links before it). A grant that is
not bound is refused with `delegation_parent_mismatch`, before any key is
looked up. Then the verifier checks at each link:

1. Signature: the signed grant (`parentCredential`) carries a valid proof made by the link's issuer
2. Delegatee: the grant names a delegate, and that delegate is the link's subject
3. Currency: the grant is inside its validity window
4. Chain integrity: each link's subject is the next link's issuer, and the last link's subject is the credential's issuer
5. Starting point: the first grant was issued by one of the trusted roots
6. Non-expansion: no step is broader than the one before it on action, target, resource, time, rate, or policy

When the caller requires the post-quantum profile, or a grant issuer's DID
document publishes an ML-DSA-44 key, every grant must carry a valid proof set.

If any check fails, the whole action credential is rejected with a
specific reason (`delegation_signature_invalid`,
`delegation_subject_mismatch`, `delegation_expired`,
`scope_exceeds_parent:<dimension>`, etc.). The same check is available
directly as `vouch.verifier.verify_delegation_chain`. The TypeScript SDK,
the Go sidecar, and the Rust core apply the same rules.

## Narrowing rules

A child keeps its parent's scope or narrows it, one dimension at a time. A
dimension a link leaves out is inherited from its parent.

- **Action and target**: a string or a list of strings. The child's set must
  sit inside the parent's. `"*"` is an ordinary string here, not a wildcard.
- **Resource**: the child's resource is the parent's, or extends it at a `/`.
  Parent `orders` covers `orders/HC-001`. Parent `orders/HC-001` does not cover
  its sibling `orders/HC-002`. `orders/*` is a literal name, so it does not
  cover `orders/HC-001` either. A child resource with a `.` or `..` segment
  (also when written `%2e`), a backslash, `%2F`, `%5C` or a control character
  is refused, because a server that tidies the URL could land outside the
  parent's resource.
- **Time**: the child's window sits inside the parent's.
- **Rate**: the child can never allow a burst the parent forbids. With the
  parent at `pl` per `pw` and the child at `cl` per `cw`, the child needs
  `cl <= pl` and `cl * ceil(pw / cw) <= pl`. Under 10 an hour, 240 a day and
  1 a minute are refused, while 2 every 12 minutes and 10 a day are allowed.
- **Policy**: see "Numeric policy limits" below.

A link that writes a dimension as `null`, or with the wrong type, is refused,
so nobody can erase a bound. A malformed parent bound refuses the step too.

## Trusted starting points

The trusted roots are the DIDs a chain may start from: the first grant must be
issued by one of them. This stops someone from signing their own "principal"
grant. `verify_delegation_chain` reports a chain that starts elsewhere as
`untrusted_principal`, and `vouch.verify` refuses it with "the chain's starting
point is not trusted".

## Numeric policy limits

Policy limits narrow by name. A `max*` limit (for example `maxSpend`) can
only be lowered by a sub-delegation, and a `min*` limit can only be raised.
Other numeric limits are carried unchanged. `policy.maxSpend` caps the
`amount` of every action under the grant. A dimension a link leaves out is
inherited from its parent, so a later link is held to it.

## Chain length and verifier budgets

There is no fixed chain-depth limit: a chain is limited by its scope, never by
the number of links. A chain in the flat form grows by one grant per step, so
long chains stay small. To keep verification cheap, a chain whose encoded size
passes 1 MiB is refused before any signature is checked
(`verifier_budget_exceeded`). A caller can set its own budget too, such as
`max_depth=`.

## Common errors

- **`delegation_link_tampered`**: a link's `parentProofValue` doesn't
  match its signed grant. Usually means the chain was reassembled out of
  order.
- **`delegation_parent_mismatch`**: a grant is not bound to the grant before
  it: its `parentGrantDigest` does not match, or the first grant is not a root
  grant, or an older nested grant embeds a chain that differs from the links
  before it. Hand the delegatee the grant chain that was built with the grant.
- **`malformed_delegation`**: a binding field has the wrong type. A
  `parentGrantDigest` that is not a string, a `delegationChain` that is not a
  list, a digest together with a non-empty `delegationChain`, or a grant that
  cannot be put in JCS form.
- **`scope_exceeds_parent:<dimension>`**: a child link tried to go beyond
  its parent on action, target, resource, time, rate, or policy.
- **`delegation_subject_mismatch`**: the grant names a different delegate
  than the link's subject. Issue grants with `to=<delegate DID>`.
- **`verifier_budget_exceeded`**: the chain is larger than 1 MiB, or passes
  a budget the caller set.
- **`untrusted_principal`** ("the chain's starting point is not trusted"):
  the chain does not start at one of the trusted roots, or none were given.
  Pass `trusted_roots=`, or run `vouch trust` with the chain's root DID.
- **`delegation_signature_invalid`**: a delegation link's signature failed
  verification. Usually a key rotation or DID Doc cache miss.

## Common patterns

### Single principal, single agent
Most common. One delegation link, the agent's action credential. Two
total credentials.

### Single principal, agent + sub-agent
Three credentials in the chain: principal -> agent -> sub-agent, plus
the sub-agent's action credential.

### Cross-organization delegation
Org A's principal delegates to its agent, the agent calls into Org B's
agent endpoint. The receiving Org B verifies the chain against its
trusted roots, which must include Org A's principal DID.

### Time-bounded delegation
Set `validUntil` on the delegation link to the desired expiry. Even if
the agent's keys are compromised later, the delegation cannot be used
after expiry.

### Single-use delegation
Set a short `validUntil` on the grant. Vouch Protocol remembers every short-lived credential it accepts until it expires, so it can never be used twice. If you run more than one server, give them one shared store. For several
servers, pass the shared store as `replay_store=`
(`vouch.replay.RedisNonceTracker`).
