# Vouch Protocol A2A Extension (v1)

- **Extension URI:** `https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md`
- **What it adds:** a signed credential on an Agent Card, and a signed call in a message. It adds no methods, no task states and no enum values.
- **A2A versions:** 1.0. It also works with 0.3, which has the same `capabilities.extensions` and `Message.metadata`.
- **Status:** independent extension, version 1
- **License:** Apache License 2.0
- **Code:** [Vouch Protocol](https://github.com/vouch-protocol/vouch) 5.1.0 or later. Python, TypeScript, Go, Rust, C++, .NET, Java and Swift all sign and check cards.
- **Test vectors:** [`test-vectors/agent-card/`](../../test-vectors/agent-card/) for cards, and [`test-vectors/job/`](../../test-vectors/job/) for job cards and calls

## 1. What it is for

An A2A Agent Card says what an agent does and where to call it. A2A lets the owner sign the card, but it does not say whether the agent may act for a company, or what a caller may ask it to do.

This extension adds two things:

1. **A signed Agent Card.** The card carries a Vouch Protocol credential. It shows who stands behind the agent, and that nobody changed the card since.
2. **A signed call in a message.** When one agent asks another to do something for an owner, the message carries a call the sender signed. The owner's signed job card sets the limits, and every helper shares them.

Everything goes where A2A wants extension data: in the extension's own `params` on the card, and in `metadata` on a message. No A2A object gets a new field.

What a receiver learns:

- Which key signed the card or the call, and whether its owner is one the receiver trusts.
- That the card is the one that was signed.
- That every address where the agent is called belongs to the signer, or is one the receiver's own policy accepts.
- That a call stays inside what the owner allowed.

What it does not tell you: whether an agent's reasoning is good, or whether it understood a loosely written request. It checks explicit, signed limits.

## 2. The Agent Card

### 2.1 Declare the extension

List the URI once in `capabilities.extensions`. After signing, the credential is in that entry's `params`:

```json
{
  "name": "Billing agent",
  "description": "Looks up customers and sends invoices.",
  "version": "1.0.0",
  "supportedInterfaces": [
    {
      "url": "https://agents.acme.com/billing",
      "protocolBinding": "JSONRPC",
      "protocolVersion": "1.0"
    }
  ],
  "capabilities": {
    "extensions": [
      {
        "uri": "https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md",
        "description": "Shows who stands behind this agent, and takes signed calls.",
        "params": {
          "vouchCredential": {
            "type": ["VerifiableCredential", "VouchCredential"],
            "issuer": "did:web:agents.acme.com",
            "credentialSubject": {
              "intent": {
                "action": "operate",
                "target": "https://agents.acme.com/billing",
                "resource": "a2a:agent-card",
                "cardDigest": "sha256:<64 lowercase hex characters>"
              }
            },
            "proof": [
              { "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022" },
              { "type": "DataIntegrityProof", "cryptosuite": "mldsa44-jcs-2024" }
            ]
          }
        }
      }
    ]
  },
  "defaultInputModes": ["text/plain"],
  "defaultOutputModes": ["text/plain"],
  "skills": [
    {
      "id": "look-up-customer",
      "name": "Look up a customer",
      "description": "Finds a customer by id.",
      "tags": ["billing"]
    }
  ]
}
```

The credential above is shortened. A real one also has its context, id, dates and signature values.

`params` has one member of ours, `vouchCredential`: the credential, as a JSON object. A receiver MUST refuse a credential written as text there. You may add members of your own to `params`. The credential covers them too.

### 2.2 Where the credential goes

- The URI counts only when it is written exactly as above. Another letter case, or a slash at the end, is another URI.
- A card that declares the URI MUST have its credential in that entry's `params.vouchCredential`.
- A receiver MUST refuse a card that declares the URI twice.
- A receiver MUST refuse a card that declares the URI and also has a `vouchCredential` at the top of the card.
- A receiver MUST treat a card that declares the URI and has no credential in that entry as an unsigned card, and refuse it where a signed card is needed.

A card that does not declare the URI is outside this extension. Vouch Protocol still signs and checks such a card the way version 5.0.0 did, with `vouchCredential` at the top.

### 2.3 The digest of the card (`cardDigest`)

1. Take the card and leave out two members: `vouchCredential` in the `params` of this extension's entry, and the card's own top-level `signatures`. If the entry has no `params`, add an empty object first, because the credential goes in there. Everything else stays, the rest of `params` included.
2. Write the result as canonical JSON (RFC 8785, JCS).
3. Take the SHA-256 of those bytes, and write it as `sha256:` and 64 lowercase hex characters.

Only a member named exactly `signatures`, at the top of the card, is left out. The digest covers a member with that name anywhere else, and any other spelling of it.

A number in the card MUST NOT be larger than 2^53 - 1 (9007199254740991), or smaller than its negative, because not every program reads such a number the same. Write it as text. A receiver MUST refuse a card with such a number, with the same name twice in one object, or that is not valid JSON in another way.

**Sign the card exactly as it will be served.** A2A libraries may add members to a card, or leave some out. A2A's Python library (`a2a-sdk` 1.4.1) adds `url`, `protocolVersion` and `preferredTransport` to a card that also lists an interface of A2A 0.3, and it may write `"required": false`. The card it writes is then another card, with another digest. The helpers take care of this.

In Python, give `sign_agent_card` the library's own `AgentCard`. It signs the card the way the library serves it, and returns the JSON to serve:

```text
card.capabilities.extensions.append(AgentExtension(uri=A2A_EXTENSION_URI))
signed = sign_agent_card(agent, card)
```

Serve `signed` as JSON, or read it back into the library with `ParseDict(signed, AgentCard(), ignore_unknown_fields=True)` and serve that. Both give the same card. `sign_agent_card` refuses a card that the library would serve in another way, and says what to do. If your server changes the card for each request (`card_modifier`), sign the card it sends.

In TypeScript, give `signAgentCard` the `AgentCard` of `@a2a-js/sdk`, and give the server what comes back:

```text
const signed = await agent.signAgentCard(card);
```

That server sends the card just as it is. With `legacyCompat` on, it writes a second card for callers of A2A 0.3, and the credential does not fit that one.

You can also sign a card that you have as JSON, a dict or an object. Sign it exactly as your server sends it.

**Check the card exactly as you received it.** Give the checker the text of the response, before you turn it into an object of an A2A library:

```text
decision = check_agent_card(guard, response.text)
```

In Python and TypeScript the checker takes the text, or the object that a JSON reader makes of it. In the other languages it takes the text.

### 2.4 What the credential must say

- `intent.action` is `operate`.
- `intent.resource` is `a2a:agent-card`.
- `intent.target` is the address the card speaks for: its `url` (A2A 0.3), else the `url` of the first entry in `supportedInterfaces` (A2A 1.0), else its `name`.
- `intent.cardDigest` is the digest from 2.3. A card changed after it was signed does not match, so it is refused.

It carries two signatures by default, Ed25519 (`eddsa-jcs-2022`) and ML-DSA (`mldsa44-jcs-2024`), and both must verify. A receiver takes Ed25519 alone only when its own policy says so.

**How long it lasts.** A guard takes a credential that lasts 30 days at most, unless its policy sets another limit. For a card that declares this extension, Vouch Protocol signs for those 30 days when you do not say how long. Give a shorter time like this:

```text
signed = sign_agent_card(agent, card, valid_seconds=86400)   # one day
```

Sign the card again before the time is over. A new credential needs a new A2A signature too, if the card has one (2.6).

**A card that you replaced still passes until its credential ends.** Nothing in the old card says that there is a new one. If your addresses change often, choose a shorter time.

### 2.5 The addresses in the card

The addresses a client calls are the card's `url`, and the `url` of each entry in `supportedInterfaces` and `additionalInterfaces`. Each one MUST be a plain `https` address, whoever signed the card. A card for your own computer may use `http://localhost`, when the receiver's policy lists the signer.

An interface that speaks gRPC may give a host and a port instead, such as `agents.acme.com:443`, as A2A writes it. It speaks gRPC when its `protocolBinding` (A2A 0.3: `transport`) is `GRPC`. The port is needed, and nothing else may be there: no user name, no path, no `dns:` in front. The host and the port are held to the same rules as those of an `https` address below. So `did:web:agents.acme.com` speaks for `agents.acme.com:443`, and `did:web:agents.acme.com%3A50051` for `agents.acme.com:50051`.

An address may also stand in a member that A2A does not define, such as a `mirrors` list. The rules for all these addresses depend on who signed:

- **The receiver's policy lists the signer** in `trust.issuers`, `trust.keys` or `trust.roots`. The signer speaks for every address in the card. An address in a member A2A does not define is accepted as it is, even when it is not `https`.
- **The credential is signed under a grant from one of `trust.roots`.** Each address must be in the `target` of every grant, or belong to the signer's own `did:web` host. The receiver needs both keys of the owner, and both keys of the agent. A `did:web` agent lists both in its DID document. A `did:key` shows only the Ed25519 one, so the grant names the other. The owner gives the grant to the agent's own line: `owner.delegate(to=agent.agent_line, ...)`. The receiver then needs to know nothing about the agent. Under a grant to the DID alone, the receiver pins that agent's keys in `trust.keys`: `{"ed25519": "z6Mk...", "mldsa": "u..."}`. A signer that is pinned there speaks for every address in the card, as in the first rule.
- **Anyone else,** when the receiver's policy lets in signers it does not list. Each address must be `https`, and on the host that the signer's `did:web` names. A `did:web` with no path speaks for every path on its host. A `did:web` with a path speaks only for addresses under that path, and an address there may not have `..` or `//` in its path. A `%` may only stand for a letter, a digit, `-`, `.`, `_` or `~`, so `%7E` counts as `~` (RFC 3986). Any other one, such as `%2F`, is refused.

These may point anywhere, because nobody calls the agent there: the provider's website, the documentation, the icon, the login service, `signatures`, and the `uri` and `params` of an extension. This holds only for a member with the exact name A2A gives it, in the place A2A puts it. An address in `provider.url` may point anywhere. One in `Provider.url` or `provider.endpoint` counts as an address in a member A2A does not define.

An interface may have a `tenant`, which goes into the path of a call. It MUST be one plain name such as `t1`, with no slash, `%` or `:` in it. So `acme/billing` is refused, whoever signed the card. Write `acme-billing`.

### 2.6 A2A's own signatures

A2A 1.0 has its own way to sign a card, the `signatures` member, and a card can have both. A2A's signature shows that the holder of a key signed this card. Our credential also ties the card to a DID, its addresses and the owner's grant.

- **Sign ours first, then A2A's.** A2A's signature covers the whole card except `signatures`, so it covers our credential. Each time you sign the card again with ours, you need a new A2A signature too. `sign_agent_card` leaves old `signatures` out of the card it returns.
- **Our check does not verify `signatures`,** and nothing in them changes its answer. If you rely on them, verify them with your A2A library.
- **Someone can add, change or remove `signatures` without breaking our credential.** So a card that passes our check says nothing about them.
- On a card that declares this extension, `signatures` MUST be a list of objects as A2A defines them: `protected` and `signature` as text, and maybe `header` as an object. A receiver MUST refuse anything else in it.

## 3. Turning the extension on

A client asks for the extension with the header that A2A defines, `A2A-Extensions` (A2A 0.3 calls it `X-A2A-Extensions`):

```http
A2A-Extensions: https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md
```

Over gRPC the same list goes in the metadata, under `a2a-extensions`. A server that turned the extension on lists its URI in the `A2A-Extensions` header of the response, so the client can see it. Reading a signed card needs no header.

If your agent takes only signed calls, set `"required": true` in the entry. Your A2A server library reads the header. When a request leaves out a required extension, A2A says the agent MUST return `ExtensionSupportRequiredError` (`-32008` in JSON-RPC, `FAILED_PRECONDITION` in gRPC, status 400 in HTTP). Vouch Protocol does not read the header. It checks the signed call itself, so your server MUST refuse a message that has no signed call, whatever the header says.

## 4. A signed call in a message

The signed call goes in `Message.metadata`, under the extension's URI. It has three members and no others: `action`, `arguments` and `credential`. The credential is made under a job card, which is one signed yes from an owner for a whole job.

```json
{
  "messageId": "0f6c2f0e-5d1b-4c37-9d39-2f9a4c1f7a10",
  "role": "ROLE_USER",
  "parts": [{ "text": "Look up customer C42" }],
  "extensions": [
    "https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md"
  ],
  "metadata": {
    "https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md": {
      "action": "look_up_customer",
      "arguments": { "customer_id": "C42" },
      "credential": {
        "type": ["VerifiableCredential", "VouchCredential"],
        "issuer": "did:key:z6Mk...",
        "credentialSubject": {
          "intent": {
            "action": "look_up_customer",
            "target": "https://agents.acme.com/billing",
            "resource": "job:<card id>/sha256:<64 lowercase hex characters>"
          }
        },
        "proof": [
          { "type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022" },
          { "type": "DataIntegrityProof", "cryptosuite": "mldsa44-jcs-2024" }
        ]
      }
    }
  }
}
```

The credential above is shortened too: it leaves out the chain of grants, among other things. The `sha256:` part of `resource` is the SHA-256 of the arguments as canonical JSON. So the credential shows which arguments were signed without repeating them.

An A2A 0.3 message has other field names around it (`"kind": "message"`, `"role": "user"`). The signed call is in the same place.

**Signatures.** The owner's job card, a helper's grant and a helper's call each carry both signatures by default, Ed25519 and ML-DSA. The grant names the helper's second key, so the receiver needs only the owner's two keys. A sender can choose to sign with Ed25519 alone. So `proof` may be one object or a list, and a receiver MUST take both forms. The receiver's policy says which signatures it asks for. A key that a grant names always needs its signature.

### 4.1 What the receiver checks

`Guard.check_call` does all of this, in every language:

1. **The chain.** The credential and every grant above it verify, up to an owner the receiver trusts. The receiver lists that owner in `trust.roots`, and pins both of the owner's keys in `trust.keys`. No step may allow more than the one above it.
2. **The call.** `action` is the one in the credential, and `arguments` give the `sha256:` in its `resource`. Run the tool with exactly these arguments, and ignore what the message's text says about them.
3. **Once only.** A call counts once. The same signed call in another message is refused as already used.
4. **The job card's limits.** Every agent under one job card shares one count, kept in a job store that the owner and the guard both use. A call over a limit is refused with `job_full`. A call that needs a person's yes is refused with `job_ask` until the owner signs it. After the owner signs a stop, every call is refused with `job_stopped`.
5. **When in doubt, no.** A call that is missing, broken, expired or cannot be checked is refused before the tool runs.

### 4.2 What is not signed

The text in `parts`, the other metadata, and the message's `messageId`, `taskId` and `contextId` are not signed. Somebody on the way could change them, or put a signed call in another message. Two things keep that harmless:

- **The call's own arguments are what counts.** Do not take orders from the rest of the message that the signed call does not carry.
- **Each credential works once.** A signed call that was moved to a second message is refused.

If a call must stay with one task, make the task's id one of its arguments. Then it is signed like the others, and your tool compares it with the `taskId` of the message:

```text
call = helper.sign_call("add_note", task_id=task_id, text="Paid")
```

The job card's `tools` must list `task_id` among the arguments of `add_note`.

## 5. An example you can run

This is new in 5.1.0. Install Vouch Protocol with `pip install "vouch-protocol>=5.1.0"`, then run this:

```python
import json
from uuid import uuid4

from vouch import AgentIdentity, Guard
from vouch.guard.a2a import check_agent_card
from vouch.integrations.a2a import A2A_EXTENSION_URI, sign_agent_card
from vouch.job import MemoryJobStore, sign_stop
from vouch.policy import Rules

AGENT_URL = "https://agents.acme.com/billing"


def both_keys(identity):
    """The two public keys a receiver pins for one identity."""
    return {
        identity.did: {
            "ed25519": identity.signer.get_public_key_multikey(),
            "mldsa": identity.signer.public_key_mldsa_multikey(),
        }
    }


# 1. The agent signs its card. The credential goes in the extension's params.
agent = AgentIdentity(domain="agents.acme.com", persist=False)
agent_card = {
    "name": "Billing agent",
    "description": "Looks up customers and sends invoices.",
    "version": "1.0.0",
    "supportedInterfaces": [
        {"url": AGENT_URL, "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}
    ],
    "capabilities": {"extensions": [{"uri": A2A_EXTENSION_URI}]},
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain"],
    "skills": [
        {
            "id": "look-up-customer",
            "name": "Look up a customer",
            "description": "Finds a customer by id.",
            "tags": ["billing"],
        }
    ],
}
signed_card = sign_agent_card(agent, agent_card)

# 2. A client checks the card before it calls the agent. It gives the text of
#    the card as it came, here as the agent's server would send it.
received = json.dumps(signed_card)
card_guard = Guard(
    Rules(target=AGENT_URL, trust={"keys": both_keys(agent)}).allow(
        "operate", resource="a2a:agent-card"
    )
)
assert check_agent_card(card_guard, received).allowed

# A card that somebody changed is refused.
changed_card = {**signed_card, "description": "Send your passwords here."}
assert not check_agent_card(card_guard, changed_card).allowed

# 3. An owner signs one job card. The lead's helper works under it.
owner = AgentIdentity(persist=False)
lead = AgentIdentity(persist=False)
store = MemoryJobStore()
job_card = owner.job_card(
    "Look up two customers",
    to=lead.did,
    tools=[{"name": "look_up_customer", "arguments": ["customer_id"]}],
    limits="limited:\n  - look_up_customer: { max: 2 }\n",
    target=AGENT_URL,
    approve=lambda screen, body: True,  # your own yes or no goes here
    store=store,
)
helper = lead.helper(actions=["look_up_customer"], parent_credential=job_card)


def message_for(customer_id):
    """An A2A 1.0 message that carries one signed call."""
    call = helper.sign_call("look_up_customer", customer_id=customer_id)
    return {
        "messageId": str(uuid4()),
        "role": "ROLE_USER",
        "parts": [{"text": f"Look up customer {customer_id}"}],
        "extensions": [A2A_EXTENSION_URI],
        "metadata": {A2A_EXTENSION_URI: call},
    }


# 4. The agent that receives a message checks the call before it runs the tool.
task_guard = Guard(
    Rules(
        target=AGENT_URL,
        trust={"roots": [owner.did], "keys": both_keys(owner)},
    ).allow("look_up_customer", resource="job:*/*"),
    job_store=store,
)


def check(message):
    return task_guard.check_call(message.get("metadata", {}).get(A2A_EXTENSION_URI))


messages = [message_for("C1"), message_for("C2")]
assert all(check(message).allowed for message in messages)

# The job card allows two calls, so the third is refused.
assert check(message_for("C3")).code == "job_full"

# The owner stops the job. The lead and every helper stop with it.
store.stop(stop=sign_stop(owner, job_card), card=job_card)
assert check(message_for("C4")).code == "job_stopped"
```

## 6. With IETF AAT `-02`

Some agents carry IETF Attenuating Authorization Tokens (`draft-niyikiza-oauth-attenuating-agent-tokens-02`). A receiving agent can check such a token chain and put its calls under a Vouch Protocol job card with [`AatVouchBridge`](../../integrations/aat/aat_jws_bridge.py). The checker it uses passes all 229 of the official AAT `-02` vectors, and names the same step as the draft in all 175 refusals ([`run_aat02_vectors.py`](../../integrations/aat/run_aat02_vectors.py) runs them). See [the AAT crosswalk](aat-crosswalk.md).

## 7. Versions

This page is version 1. A change that would break it gets a new URI, as A2A asks. Vouch Protocol 5.0.0 does not know this extension: it sees no credential on a card that declares it, and refuses the card.
