# Vouch Protocol Integration for LangChain and LangGraph

[Vouch Protocol](https://github.com/vouch-protocol/vouch) adds cryptographic tool-call signing, narrowing-only sub-agent delegation, exact-call human approval binding, and durable shared call or spend caps to LangChain and LangGraph agents.

Install from PyPI:

```bash
pip install vouch-protocol
```

## What Vouch Protocol Adds to LangChain and LangGraph

1. **Tool-call signing (`vouch.integrations.langchain`):** sign every LangChain tool call in Python before it runs (`sign_tools`, `@signed`, or `autosign()`). The model never sees or controls the signing key or credential.
2. **MCP tool signing (`SignEachCall`):** attach signed credentials in MCP `_meta["com.vouch-protocol/credential"]` when loading tools via `langchain-mcp-adapters` or `MultiServerMCPClient`.
3. **LangGraph node signing (`vouch.integrations.langgraph`):** decorate graph nodes with `@sign_node` so each node transition produces a verifiable signed credential.
4. **Exact-call human approvals and durable limits (`vouch.job` + `vouch.Guard`):**
   - Bind human approvals to the canonical digest (`job.callDigest`) of the exact tool name and arguments the human reviewed. If the agent swaps an argument (such as recipient or amount) after approval, the guard rejects the call.
   - Keep call, distinct-item, and spend counters in a `FileJobStore`, a file on disk, so limits do not reset when a LangGraph run stops and starts again, and parallel sub-agents share them. (`MemoryJobStore` shares them too, but only while one process runs.)
   - Stop a lead agent and every spawned sub-agent immediately with one owner-signed `sign_stop`.

## 1. Sign LangChain Tools Before Execution

Wrap your existing LangChain tools (or plain callables) with `sign_tools` and pass `on_signed=` to collect each signed credential (LangChain and LangGraph execute tools in isolated contexts):

```python
from vouch import AgentIdentity, Verifier
from vouch.integrations.langchain import sign_tools

agent = AgentIdentity(persist=False)
signed_records = []


def lookup_order(order_id: str) -> str:
    return f"order:{order_id}:paid"


tools = sign_tools(
    [lookup_order],
    signer=agent.signer,
    target="orders-api",
    on_signed=signed_records.append,
)

result = tools[0]("ORD-42")
assert result == "order:ORD-42:paid"
assert len(signed_records) == 1

ok, passport = Verifier.verify(
    signed_records[0],
    public_key=agent.signer.get_public_key_jwk(),
    mldsa_public_key=agent.signer.public_key_mldsa(),
)
assert ok is True
assert passport.intent["action"] == "lookup_order"
```

## 2. Sign MCP Tool Calls (`langchain-mcp-adapters`)

For LangChain agents calling MCP servers, install the adapter (`pip install langchain-mcp-adapters`) and pass `SignEachCall` as a tool interceptor. It signs with the identity that `vouch init` saved, or with the one you pass as `signer=`. Run this inside an async function. The credential travels out-of-band in `_meta["com.vouch-protocol/credential"]` so it never appears in the tool schema shown to the model:

```python
from langchain_mcp_adapters.client import MultiServerMCPClient
from vouch.integrations.langchain.mcp import SignEachCall

connections = {
    "calendar": {"transport": "streamable_http", "url": "https://cal.example.com/mcp"},
    "notes": {"transport": "streamable_http", "url": "https://notes.example.com/mcp"},
}

signing = SignEachCall(
    connections=connections,
    target={"calendar": "cal-prod", "notes": "notes-prod"},
    resource={"read_file": "files/{path}"},
)

client = MultiServerMCPClient(connections, tool_interceptors=[signing])
tools = await client.get_tools()
```

## 3. Sign LangGraph Nodes

Decorate any sync or async LangGraph node (`state -> state`) with `@sign_node` to record verifiable node execution alongside leaf tool calls:

```python
from vouch import AgentIdentity
from vouch.integrations.langgraph import sign_node

agent = AgentIdentity(persist=False)
node_records = []


@sign_node(signer=agent.signer, action="plan_step", on_signed=node_records.append)
def plan(state: dict) -> dict:
    return {**state, "planned": True}


out = plan({"task": "triage"})
assert out["planned"] is True
assert len(node_records) == 1
assert node_records[0]["credentialSubject"]["intent"]["action"] == "plan_step"
```

## 4. Exact-Call Human Approval Binding and Durable Sub-Agent Limits

Two common failure modes in LangChain and LangGraph production workflows are:

1. **Argument drift after human approval:** a reviewer approves `send_email(to="asha@acme.com", ...)`, and the agent later invokes `send_email` with a different recipient or payload.
2. **Counter resets and fan-out overruns:** in-graph call counters reset across human-in-the-loop interrupt/resume cycles, or parallel sub-agents each get their own counter instead of sharing one budget.

Vouch Protocol job cards solve both, using `Guard`, `FileJobStore`, and `approve_request`. This example shows the two sides on their own, with no graph around them: a sub-agent signs each call with `sign_call`, and the guard checks it where the tool runs.

```python
from vouch import AgentIdentity, Guard
from vouch.job import FileJobStore, approve_request, sign_stop
from vouch.policy import Rules

owner = AgentIdentity(persist=False)
lead = AgentIdentity(persist=False)

# Owner signs one job card: up to 2 lookups total, ask before sending email.
# Leaving store= unset creates a durable FileJobStore on disk under $VOUCH_DIR/jobs.
card = owner.job_card(
    "Triage customers",
    to=lead.did,
    tools=[
        {"name": "look_up_customer", "arguments": ["customer_id"]},
        {"name": "send_email", "arguments": ["to", "body"]},
    ],
    limits=(
        "limited:\n"
        "  - look_up_customer: { max: 2 }\n"
        "ask_first:\n"
        "  - send_email\n"
    ),
    target="crm-tools",
    approve=lambda screen, body: True,
)

store_id = card["credentialSubject"]["intent"]["policy"]["job"]["countedAt"]["store"]
store = FileJobStore(store_id)

# The guard needs both of the owner's public keys: Ed25519 and ML-DSA.
owner_keys = {
    "ed25519": owner.signer.get_public_key_multikey(),
    "mldsa": owner.signer.public_key_mldsa_multikey(),
}
rules = (
    Rules(target="crm-tools", trust={"roots": [owner.did], "keys": {owner.did: owner_keys}})
    .allow("look_up_customer", resource="job:*/*")
    .allow("send_email", resource="job:*/*")
)
guard = Guard(rules, job_store=store)

# Make two sub-agents under the same job card.
sub_a = lead.helper(actions=["look_up_customer", "send_email"], parent_credential=card)
sub_b = lead.helper(actions=["look_up_customer"], parent_credential=card)

# Sub-agent A and sub-agent B share one durable counter of 2 calls.
assert guard.check_call(sub_a.sign_call("look_up_customer", customer_id="C1")).allowed is True
assert guard.check_call(sub_b.sign_call("look_up_customer", customer_id="C2")).allowed is True

# Even a fresh Guard reopening the same FileJobStore after an interrupt/restart
# still sees 2/2 used and refuses the 3rd call.
guard_after_resume = Guard(rules, job_store=FileJobStore(store_id))
over_limit = guard_after_resume.check_call(
    sub_a.sign_call("look_up_customer", customer_id="C3")
)
assert over_limit.allowed is False
assert over_limit.code == "job_full"

# Ask-first tool call pauses with job_ask and records canonical callDigest.
exact_email = sub_a.sign_call("send_email", to="asha@acme.com", body="Summary attached")
ask_decision = guard_after_resume.check_call(exact_email)
assert ask_decision.allowed is False
assert ask_decision.code == "job_ask"

# Owner signs approval bound strictly to that exact request.
req_n = next(
    r["n"]
    for r in store.read()["requests"]
    if r["action"] == "send_email" and not r.get("used")
)
approve_request(owner, store, req_n, card)

# Swapping the recipient to another address fails: approval does not transfer.
swapped_email = sub_a.sign_call("send_email", to="attacker@evil.example", body="Summary attached")
swapped_decision = guard_after_resume.check_call(swapped_email)
assert swapped_decision.allowed is False
assert swapped_decision.code == "job_ask"

# Re-running the exact approved call succeeds once.
approved_call = sub_a.sign_call("send_email", to="asha@acme.com", body="Summary attached")
assert guard_after_resume.check_call(approved_call).allowed is True

# One owner-signed stop halts the lead and all sub-agents immediately.
store.stop(stop=sign_stop(owner, card), card=card)
after_stop = guard_after_resume.check_call(
    sub_a.sign_call("look_up_customer", customer_id="C4")
)
assert after_stop.allowed is False
assert after_stop.code == "job_stopped"
```

## Notes and Honest Scope

- Vouch Protocol verifies cryptographic identity, delegation narrowing, exact argument binding, and shared call or spend counters. It does not evaluate whether an agent's natural-language reasoning matches a loose user prompt.
- For single-agent apps where one process owns the agent and database with no delegation or external audit requirement, plain application code is simpler. Vouch Protocol is built for multi-agent delegation, MCP servers, A2A peers, and workflows where approvals, limits, and stops must survive across process and ownership boundaries.
- Full API reference: [vouch-protocol.org/reference/python/](https://vouch-protocol.org/reference/python/) and [github.com/vouch-protocol/vouch](https://github.com/vouch-protocol/vouch).
