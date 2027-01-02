# Python SDK Reference

The Python SDK (`vouch-protocol` on PyPI) is how you sign, verify and guard agent actions from Python. It's the reference implementation: it has the most complete set of features, and the other languages copy its API.

`import vouch` gives you the 46 names most programs need (`AgentIdentity`, `Signer`, `Verifier`, `sign`, `verify`, `sign_tools`, `delegate`, `grant_chain`, `Guard`, `Call`, `Decision`, `Policy`, `load_policy`, `StatusList`, `RevocationRegistry`, `HeartbeatSession`, `AuditTrail` and a few more). Everything else is imported from its module.

The code is laid out by job:

| Folder | What is in it |
|---|---|
| `vouch.crypto` | `jcs`, `multikey`, `data_integrity`, `data_integrity_hybrid`, `merkle` |
| `vouch.did` | `web`, `webvh`, `key` |
| `vouch.keys` | `store`, `kms`, `keyfile`, `source` |
| `vouch.identity` | `root_of_trust`, `recovery`, `fleet`, `threshold` |
| `vouch.delegation` | `grants`, `attenuation`, `replica` |
| `vouch.status` | `list`, `registry`, `authority` |
| `vouch.heartbeat` | `session`, `scheduler`, `vitals`, `trust`, `live_pass`, `canary`, `quorum`, `behavioral`, `conformance`, `intent`, `lineage` |
| `vouch.accountability` | `outcomes`, `audit_trail`, `transparency`, `flight_recorder` |
| `vouch.guard` | the guard engine and its adapters (`mcp`, `fastapi`, `hasura`, `openai`, `a2a`) |
| `vouch.policy` | the policy file reader and the rule matcher |
| `vouch.profiles` | `robotics`, `pacing`, `budgets`, `reasoning`, `reputation`, `media`, `transport` |
| `vouch.servers` | `mcp_signer`, `media`, `vitals`, `sidecar` (the client) |
| `vouch.tools` | `fence`, `scan`, `trifecta`, `onboard`, `conformance`, `cache`, `ratelimit`, `metrics` and more |
| `vouch.integrations` | the framework wrappers |

## Install

```bash
pip install vouch-protocol                # core: signing, verifying, delegation, revocation, the guard engine, heartbeat
pip install "vouch-protocol[mcp]"         # + the MCP guard (vouch.guard.mcp)
pip install "vouch-protocol[fastapi]"     # + FastAPI route guard
pip install "vouch-protocol[mcp-signer]"  # + the MCP signer server (vouch-mcp-signer)
pip install "vouch-protocol[langchain]"   # + a framework integration (one extra per framework)
pip install "vouch-protocol[all]"         # everything
```

Each profile, server, guard adapter and framework integration has an extra of the same name: `robotics pacing budgets reasoning reputation media transport mcp fastapi hasura mcp-signer validator media-server yaml redis metrics tracing spiffe langchain langgraph crewai autogen openai a2a goose mlflow safetensors n8n adk vertex streamlit agent-framework pydantic-ai strands llama-index claude-agent-sdk aws gcp all`.

Python version needs:

- `tracing` (OpenTelemetry) and `spiffe` need Python 3.10 or later.
- `agent-framework`, `pydantic-ai` and `llama-index` need 3.11 or later.
- `strands` and `claude-agent-sdk` need 3.10 or later.

The post-quantum profile is part of the core install.

## Identity

An identity is a DID plus its key pair. You make one once and sign with it from then on.

```python
from vouch import generate_identity, Signer

# Generate a new agent identity
keys = generate_identity("agent.example.com")  # returns a KeyPair with an Ed25519 key and an ML-DSA-44 key
# keys.did                = "did:web:agent.example.com"
# keys.private_key_jwk    = JWK JSON string (store securely)
# keys.public_key_jwk     = JWK JSON string (publish in DID Doc)

# Create a signer that carries both keys
signer = Signer.from_keypair(keys)

# From your own key store you may hold only the Ed25519 JWK. Such a signer
# has no post-quantum key, so it signs with post_quantum=False.
signer = Signer(private_key=stored_private_key_jwk, did="did:web:agent.example.com")
```

### Load a key file into the signer

New in 5.0.0: `Signer(private_key=...)` also takes a key file. That is the `agent.key.json` the MCP demo setup writes, or the file `vouch init --no-passphrase` writes in `~/.vouch/keyfiles`. `vouch init` prints its path after `Key file:`. Give `Signer` the path, and leave `did` out, because the file names it. If the file holds a post-quantum key, `signer.sign_post_quantum(...)` signs with it.

```python
from pathlib import Path
from vouch import Signer

signer = Signer(private_key=Path("agent.key.json"))  # the DID comes from the file
```

Only you may be able to read the file. If other users can read or change it, it is refused, and the message shows the `chmod 600` that fixes it. `Signer` also takes the file's text, say from a secret store, but then it has no file to check.

A wrong DID, a locked identity file or a post-quantum key from another identity is refused with a message that says why. A damaged file is refused too.

An identity whose lock is in the OS vault, or that is locked with a passphrase, has no key file. Its file is the one `vouch init` printed after `Identity saved to:`, in `~/.vouch/keys`. Open it by its path: `from vouch.keys import load_identity_file`, then `Signer.from_keypair(load_identity_file(path))`, adding the passphrase for one saved with a passphrase. `path` is that file's full path.

Giving `Signer` a key file is Python only for now. In TypeScript, `readKeyFile` reads a key file's text. The other SDKs read key files through `VOUCH_KEY`, which takes the file's path or its text, or the saved identity. Every key in the file comes along, so the agent goes on signing with both.

For everyday use, `AgentIdentity` keeps the identity for you:

- `AgentIdentity()` makes an identity and saves it in `~/.vouch/keys`, with its lock in the OS vault (with no vault, locked with `VOUCH_KEY_PASSPHRASE`; with neither, kept in memory with a warning). `AgentIdentity(persist=False)` keeps it in memory.
- `AgentIdentity.load()` (new in 5.0.0; on 4.4.1, `sign_tools` already finds the identity `vouch init` saved) opens the identity `vouch init` saved on this computer, the one `sign_tools` signs as. With several saved, name one: `AgentIdentity.load(did=...)` or `VOUCH_DID`. `AgentIdentity.load(private_key_jwk, did)` opens a key you hold.
- Signing outside a grant raises `ValueError` (`SigningRefusedError` from `sign_tools`). The message starts with the rule's own sentence, as before (`Delegation violates resource-narrowing rule: ...`), then says it in plain words: `You asked to sign for 'payroll/q3', and the grant you sign under covers only 'reports'. Sign for a resource inside the grant, or ask whoever gave you the grant for a wider one`. The code is `scope_exceeds_parent`.
- `agent.sign(action=..., target=..., resource=...)` signs. `amount=` states what the action spends, when a grant caps spending.
- `vouch.open_keystore()` opens the keystore at `~/.vouch/keys` (`$VOUCH_DIR/keys`).
- `vouch.resolve_did(did)` fetches a DID document (a `did:key` offline; `did:web` and `did:webvh` over the network).

The one environment variable that names a signing key is `VOUCH_KEY`. It can be a path to a key file, `kms:aws:<key>` or `kms:gcp:<key version>`, the key itself, or `ephemeral` for a throwaway key.

`VOUCH_DID` names the identity, and `VOUCH_KEY_PASSPHRASE` unlocks a key saved with a passphrase. `vouch init --env` prints the `export` lines.

**Where a saved key is kept.** The identity file stays in `~/.vouch/keys`, sealed. The key that opens it is a small random lock kept in the computer's own vault: the macOS Keychain, Windows DPAPI, or on Linux the TPM (`systemd-creds`) or the desktop keyring (`secret-tool`). It opens for this user on this computer with nothing to type, and a copied file opens nowhere else. Every SDK saves in one order: the passphrase passed; no lock with `--no-passphrase` (`plain=True`); the OS vault; `VOUCH_KEY_PASSPHRASE`; else nothing is saved and the message says what to do. `VOUCH_VAULT` picks a vault by name (`keychain`, `dpapi`, `systemd-creds`, `secret-service`) or `none`; a named vault that says no is an error. A vault-locked file is no backup: export one with `vouch keys convert --from-keystore <did> --out <file>`. Files saved before, plain or with a passphrase, still open. `keyring:<did>` and `KeyringKeyStore` are gone.

## Credential issuance

Signing turns an intent (what the agent wants to do) into a signed credential:

```python
# sign() builds and signs in one step. The issuer DID comes from the signer.
signed = signer.sign(
    intent={
        "action": "submit_claim",     # required
        "target": "claim:HC-001",      # required
        "resource": "https://insurance.example.com/claims/HC-001",  # required
    },
    valid_seconds=300,                 # default 300 (5 minutes); a whole number above zero
    reputation_score=90,               # optional, issuer's reputation assertion
    delegation_chain=[...],            # optional, list of prior links
    credential_status={                # optional, BitstringStatusList entry
        "id": "...#42",
        "type": "BitstringStatusListEntry",
        "statusPurpose": "revocation",
        "statusListIndex": "42",
        "statusListCredential": "https://issuer.example/status/1",
    },
)
# signed is a dict ready to JSON-serialize and send
```

## Post-quantum issuance

Post-quantum signing adds signatures that future quantum computers can't forge. It is on by default: `sign` makes Ed25519 and ML-DSA-44, and SLH-DSA too when the signer holds that key.

```python
keys_pq = generate_identity("agent.example.com")
signer_pq = Signer.from_keypair(keys_pq)
signed_pq = signer_pq.sign(
    action="submit_claim",
    target="claim:HC-001",
    resource="https://insurance.example.com/claims/HC-001",
)
# signed_pq["proof"] is an array of proofs over the same document: one
# "eddsa-jcs-2022" and one "mldsa44-jcs-2024" (and "slhdsa128-jcs-2024"
# when the signer holds an SLH-DSA key)

# The post-quantum library is bundled with pip install vouch-protocol. The
# verifier needs the ML-DSA-44 key as well as the Ed25519 key. A did:web DID
# lists it in its DID document; for a local check, pass it.
import vouch
ok, passport = vouch.verify(
    signed_pq,
    public_key=keys_pq.public_key_jwk,
    mldsa_public_key=signer_pq.public_key_mldsa(),
)
```

An `AgentIdentity` signs with the post-quantum key its identity holds, so every run signs
with the same key:

```python
agent = AgentIdentity()
signed = agent.sign(action="read", target="files", resource="https://files.example/x")
agent.add_post_quantum_key("slhdsa128-jcs-2024")  # a second post-quantum key, same DID
signed = agent.sign_post_quantum(
    action="read", target="files", resource="https://files.example/x",
    suites=["slhdsa128-jcs-2024"],
)
ok, passport = agent.verify(signed)
```

`agent.verify(...)` checks what the agent signed itself, and takes
`mldsa_public_key=`, `slhdsa128_public_key=`, `require_post_quantum=` and
`require_suites=` for what others signed. A new `AgentIdentity` holds its post-quantum key
from the start, and saves it with the identity. An identity loaded without one gets
one with `agent.add_post_quantum_key()`, which saves it where the identity is saved
and keeps its DID. `AgentIdentity.from_backend(did, public_key, sign)` is an identity whose
Ed25519 key stays in a cloud key service or a hardware key: `sign` gets the bytes and
gives back the signature, and each credential is checked against `public_key`. In the Windows Credential Manager a new `AgentIdentity` is saved with its
Ed25519 key alone, since one entry there holds about 2.5 KB; set
`VOUCH_KEY_PASSPHRASE` to save it in an encrypted key file with both keys. A governed
worker can be an `AgentIdentity`: its governed calls carry both signatures, Ed25519 and
ML-DSA. A did:key names only its Ed25519 key, so give `tool_policy` and `input_policy` the
ML-DSA key of each person with `keys=` (the same pins as `trust.keys`).

## Verification

Verifying checks a credential before you act on it:

```python
from vouch import Verifier

# verify returns a (is_valid, passport) tuple
outcome = Verifier.verify(signed, public_key=keys.public_key_jwk)
is_valid, passport = outcome

if is_valid:
    p = passport
    print(f"Agent {p.sub} did {p.intent['action']} on {p.intent['resource']}")
else:
    print("Rejected:", outcome.reason)
```

A "valid" answer means all of these held:

- The proof was checked. With no `public_key`, the verifier finds the key from the issuer's did:key, did:web or did:webvh. With no key at all, it refuses: "no key to check the signature with".
- Every proof is made for `assertionMethod` by a verification method of the issuer's own DID.
- `vouchVersion` is supported.
- `intent.resource` is a non-empty string.
- The validity window holds (clock skew 0 to 120 seconds, 30 by default).
- `credentialStatus` was checked, unless you pass `check_status=False`.
- A delegation chain starts at one of the trusted roots (`trusted_root=`, or the `trust.roots` of a policy you pass as `policy=`). `trusted_root=` takes one DID, a list of DIDs, or a map from DID to key. An empty list (`trusted_root=[]`) trusts no starting point. A library verifier reads only what it's given. `vouch trust` writes `trust.roots` in `$VOUCH_DIR/policy.json`, which only the command-line tools read.
- The credential hadn't been accepted before. Vouch Protocol remembers every short-lived credential it accepts until it expires, so it can never be used twice.
  - If you run more than one server, give them one shared store: `replay_store=RedisReplayStore(redis.Redis.from_url("redis://cache:6379"))`.
  - Turn it off for one check with `replay_store=False`.
  - Single use covers credentials valid for 12 hours or less. A longer-lived one, such as a badge, is meant to be shown many times and isn't remembered (`max_replay_window=` moves that line).

The answer also carries `.reason`, a short fixed explanation when it's not valid. When a chain of grants is the problem, or the credential was already used, `.code` has one fixed word for it, such as `scope_exceeds_parent` or `nonce_replay`.

To check only a credential's shape and dates, with no signature check, call `Verifier.check_structure_only(credential)`. It never says who made the credential. So use it to reject junk early, never to trust one.

To apply a policy file's `trust`, `credential`, `checks`, `network` and `rules` sections, pass `policy=`: `vouch.verify(credential, policy=load_policy())`. A credential from an issuer the policy doesn't trust comes back not valid. When the policy has rules, the credential's action, target and resource must fit them, as they must for a guard. When the policy has rules, the credential must name the policy's `target` (when it names one), and the resource must be one name, with no `*` in it (a tool that signs all its arguments may have `*` in a value, as a guard takes it). A status list older than the `statusMaxAge` of the rule's tier isn't used, as in a guard. A rules document with no rules allows nothing. A call the rules don't allow comes back not valid, with a reason such as "no matching rule". So does a call whose rule names a freshness tier that needs a live session, a fresh intent seal or an authority check, because only a guard sees those. With a policy, check a delegation grant with `as_grant=True`: a grant is never the credential for a call. When the policy has rules and names its `target`, the grant must name that same target, or no target. Rules that allow nothing refuse every grant.

The async form looks up DIDs in parallel and caches them. It takes the same arguments and returns the same answer:

```python
from vouch import Verifier

async def main():
    is_valid, passport = await Verifier.averify(signed, public_key=keys.public_key_jwk)
```

On an instance, `await Verifier(...).acheck_vouch_credential(...)` is the async twin of `check_vouch_credential`.

## Guards

A guard decides whether a call may run. It sits on the receiving side.

1. `Guard()` reads the policy file `vouch-policy.json`.
2. `guard.check(credential, Call(action=..., resource=...))` returns a `Decision` (`.allowed`, `.reason`, `.detail`, `.code`, `.passport`, `.rule_id`).

The same engine sits behind `vouch.guard.require` for functions, `vouch.guard.mcp`, `vouch.guard.fastapi`, `vouch.guard.hasura`, `vouch.guard.openai` and `vouch.guard.a2a`.

By default, every guard keeps a credential to one hour, binds it to the exact call, accepts it once, and always applies the rules. See `reference/integrations.md` for the code.

To sign a list of tools in one line, use `vouch.sign_tools([...])`.

To write the rules in Python, with no JSON, use `vouch.policy.Rules` (new in 5.0.0; on 4.4.1 write a policy file):

```python
from vouch.policy import Rules

# boss and agent are AgentIdentity objects. A did:key signer needs both its keys pinned.
rules = Rules(target="crm", roots=[boss.did]).allow("read_customer", resource="customers/**")
guard = Guard(rules.trust_key(boss).trust_key(agent))
```

`Rules` writes the policy file's own text and reads it with the same loader, so the checks and the messages are the same. `Rules()` allows nothing. Each `.allow(...)` adds one rule, and every rule needs a resource. A rule is for every caller the policy trusts, unless `did=` names one. Use it wherever a policy goes: `Guard`, `FastMCP(policy=...)`, the MCP signer and `vouch.verify(..., policy=...)`, which then checks the credential against the rules too. `rules.to_dict()` gives the policy file's JSON.

## Job cards in a few lines

A job card is the one grant an owner signs for a whole job (`vouch job`, or `owner.job_card(...)`). Vouch Protocol checks actions, not thoughts: each guarded action is checked against the card before it runs, and a mistake the card allows still gets through, so keep it as narrow as the job.

The main way is to write the limits yourself, as `limits=` (the card's YAML, or `vouch job --limits card.yaml`):

```python
card = owner.job_card("Find out why sales dropped in March", to=agent, target="acme",
                      limits="free:\n  - read_sales\nask_first:\n  - deploy\n")
```

Without `limits`, give `tools=` and the prompt gives a draft card for the owner to check. The draft comes from word rules, with no model, and it does not understand the prompt. It starts from the owner's own rules (each tool's `group`, and `policy=` when given) and only narrows them: a tool the prompt does not clearly name asks first, pay, health, personal and secret data is never free unless the owner's rules say so (a tool counts by its name and description, so `read_salaries` is pay data), a broad tool such as `run_sql` or a shell always asks first with a narrower tool or a read-only login named, and a prompt too vague to go on puts every tool in ask-first and gives one short `question`.

Under the card, a lead makes helpers and each one signs calls in one line:

```python
helper = lead.helper(actions=["look_up_customer", "send_email"], parent_credential=card)
request = helper.sign_call("look_up_customer", customer_id="C1")
decision = guard.check_call(request)   # on the tool's server
```

- `helper` and `sign_call` sign with both keys, Ed25519 and ML-DSA. A helper gets both when it is made, and its grant names them. The card names the lead's keys when it is made for the agent (`to=agent`) or for its line (`vouch whoami --keys`). The only setup is the owner's pin, both keys in the guard's `trust.keys`. A helper or a card that names no second key, such as one made with 5.0.0, is checked on its Ed25519 signature when the owner is pinned with both keys, and the guard's log says so. Otherwise it is refused, and the log says what to make again. To take one signature, the policy sets `"credential": {"requirePostQuantum": false}`, the card is made for the DID alone, and both calls get `post_quantum=False`.
- `lead.helper(actions=[...])` makes a new identity and a grant for those actions under the card. A helper is never wider than the agent that made it, and its calls count against the card's limits with the whole family's. Give the card once as `parent_credential=`; a helper remembers its chain, and so does an agent run under `VOUCH_GRANT`.
- `helper.sign_call(action, **arguments)` finds the card and signs the call for exactly these arguments. It refuses, before signing, an action that is not on the card or not in the helper's grant. `target=` picks the service when the grant names more than one.
- `guard.check_call(request)` takes the request as a dict or as JSON text, and gives the same decision as `guard.check`. Run the tool with exactly the request's `arguments`: a changed argument is refused.
- `vouch job` lists what waits for the owner short: one entry per card line, whoever asked, such as "look_up_customer: 80 calls from 20 agents wait for you, because its limit of 20 is reached." Under it comes each agent that asked there, how many times, and its `vouch job approve N`. Lines that ask first come first.
- A copy of an agent (`issue_replica_identity`) comes back as an `AgentIdentity`. Under a job card it may make helpers too, never another copy. Without a card it hands nothing on.
- The same names are in every language, in its own style (`helper`, `signCall`, `checkCall` in TypeScript; `Helper`, `SignCall`, `CheckCall` in Go and .NET).

## Session Live passes (Heartbeat Protocol)

A live pass lets a long-running agent keep proving it's still healthy. The agent checks in regularly (a heartbeat), and its trust fades if it stops. This applies where the guard requires a live pass.

```python
from vouch.credential import build_live_pass

live_pass = build_live_pass(
    subject_did="did:web:agent.example.com",
    vitals_dids=["did:web:vitals.example.com"],
    decay_lambda=0.01,          # trust decay rate per second
    initial_trust=1.0,          # starting trust
    max_ttl_seconds=3600,       # hard expiry
    scope=["read", "write"],
    valid_seconds=120,
)
```

Then:

- Run it with `HeartbeatSession(subject_did=..., signer=..., audience=<vitals DID>)`. The agent signs every heartbeat request.
- Validate with `HeartbeatVitals`.
- A vitals service signs the live pass it issues with `vouch.credential.sign_live_pass`.
- A verifier checks it with both of the service's keys: `verify_live_pass(live_pass, vitals_public_key, mldsa_public_key=vitals_mldsa)`.

The pieces live in `vouch.heartbeat.session`, `.scheduler`, `.vitals`, `.live_pass` and `.trust`.

Each new session names the one it follows. Two sessions opened after the same one by the same key prove the key was copied (`vouch.heartbeat.lineage`).

See `reference/state-verifiability.md`. For budgets, rate limits and audit trails, see `reference/budgets-limits-audit.md`.

## Trust Entropy decay

Verifiers use the LivePass's `decayLambda` to work out current trust:

```python
from vouch.heartbeat.trust import compute_trust_at, check_trust_threshold
from datetime import datetime, timezone

trust = compute_trust_at(live_pass, at_time=datetime.now(timezone.utc))
# trust = initialTrust * exp(-decayLambda * elapsed_seconds)

if check_trust_threshold(live_pass, threshold=0.9):
    allow_high_stakes_operation()
```

## Reputation engine

The reputation engine keeps a score for each agent from the outcomes you record:

```python
import redis.asyncio as redis
from vouch.profiles.reputation.engine import ReputationEngine, RedisReputationStore

engine = ReputationEngine(store=RedisReputationStore(redis.Redis(host="localhost", port=6379)))

# Record outcomes (each returns the new score)
await engine.record_success("did:web:agent.example.com", "claim_submitted_successfully")
await engine.record_failure("did:web:agent.example.com", "did_not_respond")

# Read score and tier
score = await engine.get_score("did:web:agent.example.com")
print(score.score, score.tier)  # e.g., 85, "trusted"
```

Backends: `MemoryReputationStore`, `RedisReputationStore`, `KafkaReputationStore`.

A read raises `ReputationStoreError` when the store cannot answer. For example,
Redis is down, or it holds a value the store did not write. You get an error,
never a neutral score in place of an unknown one. Catch it where you read a
score, and treat the agent as one you do not know yet:

```python
from vouch.profiles.reputation.engine import ReputationStoreError

try:
    score = await engine.get_score(did)
except ReputationStoreError:
    score = None  # unknown, so give this agent the least room
```

A slash or a boost takes a finite number, such as `5` or `2.5`. Infinity or NaN
(not a number) is refused with a `ValueError`. An amount that is not an int or a
float, such as `True`, is refused with a `TypeError`. Nothing is saved when an
amount is refused.

## DID-level revocation

This cancels a whole identity at once, for example when its key is stolen:

```python
import redis
from vouch import RevocationRegistry
from vouch.status.registry import RedisRevocationStore

client = redis.from_url("redis://localhost:6379", socket_timeout=2, socket_connect_timeout=2)
registry = RevocationRegistry(local_store=RedisRevocationStore(client))

await registry.revoke(
    did="did:web:compromised-agent.example.com",
    reason="key_compromised",
)

# A guard checks it on every call when you hand it the registry:
# Guard(policy, revocation_registry=registry). It refuses with
# "credential revoked", or "revocation status unavailable" when it cannot answer.
```

## BitstringStatusList (credential-level revocation)

This cancels one credential at a time. The issuer keeps a list of bits, one per credential, and sets a bit to revoke it.

```python
import vouch
from vouch import StatusList
from vouch.status.list import build_status_list_entry, FilesystemStatusListStore

# Issuer side
store = FilesystemStatusListStore("status-1.json")  # any folder your service can write to
try:
    status_list = store.load()
except FileNotFoundError:
    status_list = StatusList(status_list_id="https://issuer.example/status/1")

# Issue new credential with status entry
index = status_list.allocate_index()
store.save(status_list)  # persist cursor

entry = build_status_list_entry(
    status_list_credential="https://issuer.example/status/1",
    status_list_index=index,
)
# attach `entry` as credential_status when signing

# Revoke later
status_list.revoke(index)
store.save(status_list)
published = signer.sign_status_list(status_list)   # publish it at the stable URL
# It signs with Ed25519 alone, like sign(). An issuer that publishes a
# post-quantum key passes post_quantum=True.

# Verifier side: credentialStatus is checked by default
ok, passport = vouch.verify(signed)   # refused with "revoked" once the bit is set
```

## CLI

`pip install vouch-protocol` installs the `vouch` command:

```
vouch init [--domain DOMAIN]            Generate keypair + DID (did:key, or did:web with --domain); --env prints the VOUCH_DID and VOUCH_KEY exports
vouch whoami                            Print the saved identity's DID
vouch did-document [--out did.json]     Print the DID document a did:web identity hosts
vouch sign MESSAGE                      Sign a message or payload
vouch verify credential.json            Verify a credential, a grant or a grant chain (--key, --trust, --policy)
vouch delegate --to DID ...             Grant a narrow part of what you may do (--parent passes on a grant you hold)
vouch bind alice.pem                    Say which workspace (SPIFFE) your agent runs in, in bindings.json
vouch trust DID                         Trust a starting point for delegation chains, in the policy in use
vouch untrust DID                       Stop trusting it (vouch trust alone lists them)
vouch revoke DID                        Stop an agent at this server from its next call on (a grant file stops one grant, --undo lets it in again)
vouch policy init --root DOMAIN         Write a vouch-policy.json for agents that hold a grant from DOMAIN
vouch policy init --signer --action A   Write one that says what this machine's own identity may sign
vouch policy check                      Check it, and list every problem (--show prints it as it was read)
vouch keys convert                      Convert an older key into the one Multikey key file format
vouch git init                          One-command Git workflow setup
vouch sidecar                           Run the signing sidecar (starts the Go vouch-sidecar binary)
vouch connect https://.../mcp           Let Codex or Claude Code use a protected MCP server: signs each call on the way
vouch mcp-signer                        Run the MCP signer server
vouch media sign | verify | serve       Sign and verify images, or run the media server
vouch vitals                         Run a heartbeat vitals service
vouch onboard                           Guided adoption wizard (writes vouch-policy.json)
vouch history DID                       One agent's timeline from local records, each record checked (--json)
```

## Naming the issuers you trust (did:key)

Anyone can make a did:key in a moment. So a verifier given no key source accepts a did:key issuer only once you name it. To check your own credential, use `AgentIdentity.load().verify(credential)`. A did:web agent needs neither key, because its web document lists both.

```python
import vouch

# A signed call carries two signatures, and a did:key name holds only one of the
# keys, so pass both:
ok, passport = vouch.verify(credential, public_key=issuer_key, mldsa_public_key=issuer_mldsa_key)
# or a policy that pins both under trust.keys: vouch.verify(credential, policy=policy)
```

Otherwise the answer is not valid, with the reason "the issuer is a did:key that was not pinned or listed: pass its key, or list its DID in the trusted roots" (`vouch.verifier.REASON_UNPINNED_DID_KEY`).

- The same holds for `Verifier.verify` and `Verifier.check_vouch_credential`.
- Code that decides which issuers to trust after the call (a guard does) passes `require_pinned_did_key=False`.
- `vouch verify` on the command line accepts your own saved identities. For another agent's did:key, it takes that agent's keys file: `vouch verify credential.json --trust agent.txt`, where the agent made `agent.txt` with `vouch whoami --keys > agent.txt`.

## The agent's grant, with no change to its code

`VOUCH_GRANT=grant.json python3 agent.py` signs every call of the agent under the grant in that file. A call it doesn't cover is refused and doesn't run. `delegation.md` has the details.

## What a call spends

You can put a spending cap in a grant, and every call under it must state its amount:

- `vouch.delegate(..., max_spend=100)`, `agent.delegate(..., max_spend=100)` and `vouch delegate --max-spend 100` write a spend cap into the grant (`policy.maxSpend`).
- The signing wrappers take `amount=`: the name of the argument that holds the amount, or a function of the arguments. It's signed as `intent.amount`. An argument the call leaves out counts with the function's own default. A decorator that fills in the amount from inside its body can't be seen, so let the call pass it.
- Under a capped grant, a call that states no amount, or one over the cap, doesn't run.


```python
tools = vouch.sign_tools([charge], signer=agent, parent_credential=grant,
                         target="api.bank", resource="invoices/{invoice_id}",
                         amount="total")
```

## Traces (OpenTelemetry)

Traces let you see Vouch Protocol's signing and checking in your usual monitoring tools.

`pip install "vouch-protocol[tracing]"` (Python 3.10 or later), then turn it on:

```python
import vouch.telemetry
vouch.telemetry.enable()                          # the global tracer provider
vouch.telemetry.enable(tracer_provider=provider)  # or your own
```

It's off until you call `enable`.

The spans are `vouch.sign`, `vouch.delegate`, `vouch.verify`, `vouch.guard`, `vouch.heartbeat` (a vitals service checking one heartbeat) and `vouch.live_pass.verify`, each with a `vouch.decision` event. Attributes include `vouch.operation`, `vouch.did`, `vouch.intent.action`, `vouch.credential.id`, `vouch.proof`, `vouch.decision`, `vouch.refusal.reason` and `vouch.refusal.detail`.

What a span leaves out:

- It never carries the call's arguments, the intent's resource, keys or proof values.
- A refusal reason is cut to its fixed words (DIDs become `<did>`, details after a colon are dropped).
- For a refused call, the claimed issuer is left off, because before verification it's only a claim.
- On a refused call, the trace shows no text the caller chose: the action is `<action>`, and the credential and session ids stay off.

Allowed calls log at INFO and refused calls at WARNING. In a program that sets up no logging at all (no handler, no level), a guarded function prints its first allowed call once, with how to see every one (`logging.basicConfig(level=logging.INFO)`); a program that adds a handler or sets a level sees no change. A FastMCP server sets up INFO logging itself, so its allowed lines show already. The guard's log line keeps to the same rule. A refused line shows a short digest (`sha256:` and 16 hex digits) of the issuer, the tool name and the resource, and its detail in fixed words. An issuer your policy names is shown as written. To find refusals for one tool, search for its digest: `printf '%s' 'read_file' | sha256sum | cut -c1-16`.

To see refusals from partners you know, name them: `enable(record_refused_issuers=["did:web:partner.example.com"])`. A refused credential whose claimed issuer is exactly one of those DIDs then carries `vouch.refusal.issuer`. Any other issuer is still left off.

A refusal doesn't mark the span as an error. The full list is `docs/observability/opentelemetry.md`.

## SPIFFE bridge

Use this if your team already gives workloads a SPIFFE identity (SPIRE, a service mesh). It ties an agent's DID to the workload it runs as. Then a stolen credential sent from a different workload is refused.

`pip install "vouch-protocol[spiffe]"` (Python 3.10 or later).

The agent signs a small `VouchSpiffeBinding` credential: "I am this DID and I run as this SPIFFE ID". Made from an SVID (the agent's SPIFFE certificate), it is signed only after the SDK has checked that SVID:

```python
from vouch.identity import spiffe

svid = spiffe.fetch_svid()                  # X.509-SVID from the Workload API, checked
binding = spiffe.issue_binding(signer, svid)  # one day by default, at most 30 days
```

On the server, hand the guard the bindings you accept, and pass the mTLS peer's SPIFFE ID with each call:

```python
from vouch.guard import Guard, Call

bindings = spiffe.SpiffeBindings([binding], trust_domains=["example.org"])
guard = Guard(policy, spiffe=bindings)
peer = spiffe.peer_spiffe_id(ssl_socket.getpeercert(binary_form=True))
decision = guard.check(credential, Call("read", resource, peer_spiffe_id=peer))
```

In place of a list, `SpiffeBindings` takes a file name: `spiffe.SpiffeBindings("bindings.json")`. The command `vouch bind alice.pem --valid-for 30d` writes that file: it signs a binding with this machine's identity, for the SPIFFE ID in the certificate (or for a `spiffe://` ID you type). The guard reads the file again at every call, so a new binding counts at once and a removed one stops at once. While the file is missing or damaged, nothing in it counts. One binding that doesn't verify stops only itself, and the log names it. For an agent at a domain (a did:web), the binding is checked with the key its call was checked with, so run `vouch bind` again when the agent gets a new key.

After the credential verifies, the guard looks for a valid binding signed by the verified issuer that names exactly that peer.

- With none, it refuses with `untrusted issuer` and a fixed detail (`no SPIFFE ID from the mTLS peer`, `no SPIFFE binding for this issuer`, `the mTLS peer SPIFFE ID does not match the binding`, and a few more).
- A refused call doesn't use the credential up.
- The option is off unless given.
- `accept_presented=True` lets a caller send its binding with `Call(spiffe_binding=...)`.
- A binding carries two signatures, Ed25519 and ML-DSA, by default (`post_quantum=False`, or `vouch bind --no-post-quantum`, for Ed25519 alone). When post-quantum is asked of the agent (the default, or that proof on its call was checked, or you pinned its ML-DSA key), a binding counts only with both, loaded or sent with the call, and the ML-DSA one is checked with the key the call was checked with. Under a job card whose owner you pinned with both keys, an agent whose ML-DSA key the guard does not know is checked on Ed25519, its call and its binding alike. Pin a did:key's ML-DSA key in `trust.keys`.

The Go sidecar has the same bridge (`go-sidecar/spiffe`), and a binding made in Python is byte for byte the one Go makes. The full guide is `docs/spiffe-bridge.md`.

To have the FastAPI or Starlette adapter read the peer for you, give `RouteGuard` a `PeerCertificate` built from the trust bundle of each trust domain you accept. It's off unless given; no bundle, no reader. The bundle is the path of a PEM file, or a list of certificates.

```python
from vouch.guard.fastapi import RouteGuard

route_guard = RouteGuard(guard, peer_certificate=spiffe.PeerCertificate({"example.org": "workspaces-ca.pem"}))
```

The guard needs `spiffe=` as well. A reader whose guard has no bindings would check nothing, so the server doesn't start, and the error shows the line to add.

Certificates may use ECDSA P-256 or P-384 with SHA-256 or SHA-384, RSA (PKCS #1 v1.5 or PSS) of 2048 to 16384 bits with SHA-256, SHA-384 or SHA-512, or ML-DSA-44, -65 or -87; anything else, such as Ed25519, P-521 or SHA-1, is refused with `svid_untrusted` and a detail that names it.

How it reads the peer:

- It reads the client certificate from the ASGI `tls` extension, never from a header.
- The leaf must have exactly one SPIFFE URI SAN, not be a CA, and chain to the bundle of the trust domain its own ID names. So another domain's CA can't mint its IDs.
- Anything else gives no peer, and the guard refuses with `no SPIFFE ID from the mTLS peer`.

An MCP server takes the same `peer_certificate=`, on `vouch.guard.mcp.FastMCP` and `guard_server`:

```python
from vouch.guard import Guard
from vouch.guard.mcp import FastMCP
from vouch.identity import spiffe

mcp = FastMCP(
    "files",
    guard=Guard(spiffe=spiffe.SpiffeBindings("bindings.json")),
    peer_certificate=spiffe.PeerCertificate({"example.org": "workspaces-ca.pem"}),
    hostname="tools.example.org",
)
app = mcp.streamable_http_app()
```

`hostname` is the name your callers use, on any port. The MCP library answers only to `localhost` until it's told a name, and `localhost` goes on working. `guard_server` takes `hostname=` too. The policy can list names too, in `network.allowedHosts`. If web pages call a server that asks for no client certificate, list where they are served in `network.allowedOrigins`.

Uvicorn checks the client's certificate but doesn't pass it on to your app. Add one class to its command, and it does:

```bash
uvicorn server:app --http vouch.integrations.uvicorn_tls:HTTPProtocol --ssl-keyfile server.key --ssl-certfile server.pem --ssl-ca-certs workspaces-ca.pem --ssl-cert-reqs 2
```

- `--ssl-ca-certs` is the authority that signs your workspaces' certificates. `--ssl-cert-reqs 2` means every client must show one.
- Uvicorn takes a class on the command line from release 0.36. In code, any release takes `uvicorn.run("server:app", http=HTTPProtocol, ...)`.
- If something is missing, every call is refused, and the log says once what to add.

Hypercorn, Daphne and Granian don't pass the certificate on either. There, set the extension from your own TLS layer or a server hook. `spiffe.tls_extension_from_ssl_object(ssl_object)` builds it from a connection whose context required and validated a client certificate. On Python 3.13 and later it uses the verified chain. Before that it uses the leaf alone, so only a leaf signed directly by a bundle authority works.

## One agent's history

`vouch history <did>` shows one agent's timeline from what this machine keeps about it. It checks every record and prints one timeline. `--json` gives JSON.

It reads the audit trail, the flight recorder, transparency log receipts, grants, a heartbeat vitals service's revocations and session lineage, and live passes.

```
vouch history did:key:z6Mk... --audit-trail audit.jsonl --audit-head audit-head.json \
  --audit-head-key z6Mk... --grants ./grants --vitals-dir ~/.vouch/vitals \
  --key did:web:boss.example.com=z6Mk...
```

Each record is marked ok, FAILED (with a reason), unchecked, or unsigned.

- A record is ok only when it checks out against a key you gave (`--key DID=KEY`, `--audit-head-key`, `--log-key`) or the agent's own did:key.
- An audit trail needs a signed head from a keeper you trust. A head the agent signed itself never counts.
- An edited audit entry fails with `hash_mismatch`, a deleted one with `sequence_broken`, and a trail cut short with `truncated`.
- It never goes to the network and never shows call arguments, keys or proof values.
- It exits 1 when any record failed, and 2 on bad input.

In code: `build_history`, `history_json` and `render_table` from `vouch.accountability.history`. The full guide is `docs/agent-history.md`.

An audit head and a log's tree head need both signatures. For ones made with an older version, add `--no-require-post-quantum`.

For a grant, a log entry or a session opening, history can't know a post-quantum proof was expected unless you give the signer's ML-DSA-44 key: `--key DID=mldsa:MULTIKEY` (the `publicKeyMultibase` of that key in its DID document; `mldsa_keys` in `build_history`).

- Without it, a post-quantum proof set is unchecked, and one cut down to its Ed25519 proof looks like an ordinary signed record.
- With it, the whole proof set is checked. A grant, log entry or session opening from that signer with no ML-DSA-44 proof fails with `post_quantum_proof_missing`.

## Command line notes

- `vouch --version` prints the installed version.
- `--key` on `vouch sign`, `vouch delegate` and `vouch media sign` takes where the key is, in the `VOUCH_KEY` forms: a key file path or `ephemeral`. A key typed on the command line is refused, since it would stay in shell history. `VOUCH_KEY` still takes a key inline.
- `vouch sign "approve order 42"` signs free text as the action `sign_message`, with the text as its resource.
- A second identity: give it a domain, or its own folder with `VOUCH_DIR=~/.vouch-second vouch init`.
- `vouch init --add-post-quantum-key --slh-dsa` also adds an SLH-DSA key.

## Modules quick-map

| Module | Purpose |
|---|---|
| `vouch.signer` | Credential signing |
| `vouch.verifier` | Verification with structured reasons (`VerifyOutcome.reason`), sync and `averify` |
| `vouch.credential` | Credential and LivePass builders |
| `vouch.crypto.data_integrity` | eddsa-jcs-2022 proof construction |
| `vouch.crypto.data_integrity_hybrid` | the post-quantum proof set (eddsa-jcs-2022 + mldsa44-jcs-2024) |
| `vouch.crypto.multikey`, `.jcs`, `.merkle` | Multikey encode / decode, RFC 8785 canonicalization, Merkle trees |
| `vouch.did.web`, `.webvh`, `.key` | DID resolvers and DID Document builders |
| `vouch.keys` | Local keypair generation; `.store`, `.kms` (AWS KMS, Google Cloud KMS), `.keyfile`, `.source` |
| `vouch.delegation` | `grants`, `attenuation`, `replica` |
| `vouch.status.list` | BitstringStatusList primitives |
| `vouch.status.registry` | DID-level revocation registry |
| `vouch.status.authority` | Authority state |
| `vouch.replay` | Replay store: atomic `check_and_mark` (memory or Redis), fails closed |
| `vouch.guard` | The guard engine and its adapters |
| `vouch.policy` | The policy file reader (`load_policy`) and rule matcher |
| `vouch.profiles.reputation` | Reputation engine and storage |
| `vouch.profiles.budgets` | Budget credentials and the payment verifier (`check_and_record`) |
| `vouch.limit_store` | Where spending totals are kept: in memory, in a file, or in a store of your own |
| `vouch.accountability.audit_trail` | Hash-chained audit trail, signed exports and signed heads |
| `vouch.accountability.history` | One agent's history from local sources, each record checked (`vouch history`) |
| `vouch.identity.spiffe` | The SPIFFE bridge: SVID checks, `issue_binding`, `verify_binding`, `SpiffeBindings` |
| `vouch.telemetry` | OpenTelemetry spans, off until `enable()` |
| `vouch.heartbeat` | Heartbeat Protocol: `session`, `scheduler`, `vitals`, `trust`, `live_pass`, `canary`, `quorum`, `behavioral`, `lineage` |
| `vouch.tools.cache`, `.ratelimit`, `.metrics` | DID Doc cache, sliding-window rate limiting, Prometheus metrics |
| `vouch.net.fetch`, `.ssrf` | The guarded fetcher (HTTPS, address checks) |
| `vouch.servers` | `mcp_signer`, `media`, `vitals`, `sidecar` (`SidecarClient`) |
| `vouch.cli` | Command-line interface |
| `vouch.integrations.*` | Framework wrappers |
