# Your first protected MCP server

In about ten minutes you will build a small MCP server that only answers calls that are signed, and only does what you allow.

The server has two tools: `read_customer` and `delete_customer`. You will allow reading and not deleting. Then you will see four calls:

1. A call with no signature is refused.
2. A signed read is allowed.
3. A signed delete is refused, because you did not allow it.
4. The customer is still there.

Last, you will share a smaller permission with a helper agent, and see the helper refused for anything you did not share.

You need Python 3.10 or newer and a terminal. The commands below are for Linux and macOS. Python 3.11 or newer gets the newest MCP.

Prefer a notebook? [Open this lesson in Colab](https://colab.research.google.com/github/vouch-protocol/vouch/blob/main/docs/lessons/first-protected-mcp-server.ipynb). It runs the same steps.

---

## Step 1: Install

Make a new folder for the lesson and a private Python environment inside it, so nothing clashes with other projects:

```bash
mkdir vouch-lesson && cd vouch-lesson
python3 -m venv .venv && source .venv/bin/activate
pip install "vouch-protocol[mcp]"
```

| Part | What it means |
|---|---|
| `mkdir vouch-lesson && cd vouch-lesson` | Make a folder and move into it. `&&` runs the second command if the first one worked. |
| `python3 -m venv .venv` | Make a private Python environment in the folder `.venv`. |
| `source .venv/bin/activate` | Use that environment in this terminal. Your prompt now starts with `(.venv)`. |
| `pip install` | Download and install a Python package. |
| `vouch-protocol` | The Vouch Protocol package. It signs and checks calls. |
| `[mcp]` | An optional part of the package, called an extra. It also installs the MCP software (the `mcp` package) that a server needs. Leave it out and the server stops with `No module named 'mcp'`. |
| `"..."` | The quotes stop your shell from reading the square brackets as a file pattern. Keep them. |

Check it:

```bash
vouch --version
```

Expected output:

```
vouch-protocol 5.0.0
```

A newer number is fine.

## Step 2: Make an identity

An identity has a public name, called a DID, and two private keys. Every call is signed with both: one is the everyday Ed25519 signature, and the other is ML-DSA, a newer kind made to hold up against quantum computers. The owner of the server signs with this identity. Save this as `make_owner.py`:

```python
from vouch import AgentIdentity
from vouch.keys.store import EncryptedFileKeyStore

store = EncryptedFileKeyStore(password="lesson-only")  # the password that locks the saved key
owner = AgentIdentity(store=store)  # a new identity, saved in ~/.vouch/keys
open("owner-did.txt", "w").write(owner.did)  # write down its name for the next steps
open("owner-mldsa.txt", "w").write(owner.signer.public_key_mldsa_multikey())  # its second public key
print("owner:", owner.did)
```

| New thing | What it does |
|---|---|
| `AgentIdentity` | Holds an identity and signs with it. One object does both. |
| `EncryptedFileKeyStore(password=...)` | Saves the key in `~/.vouch/keys`, locked with the password, so the next steps can use it. |
| `owner.did` | The public name of the identity. It is safe to share. |
| `public_key_mldsa_multikey()` | The public half of the ML-DSA key. It is safe to share. The name does not hold it, so the server is given it in Step 3. |

Run it:

```bash
python make_owner.py
```

Expected output (your DID will be different):

```
owner: did:key:z6MkikYnEgLParK9q2t7RseJVuUgLyy2eTJXQnb9rXzFGSMe
```

The password is written in the code to keep the lesson short. For real use, pick your own and keep it out of your files.

## Step 3: Write the rules

The rules say whose signature counts and what anyone may do. One command writes them to `vouch-policy.json`:

```bash
vouch policy init --root $(cat owner-did.txt) --target customers --action read_customer --resource customers
```

| Part | What it means |
|---|---|
| `vouch policy init` | Write a new rules file, `vouch-policy.json`. |
| `--root $(cat owner-did.txt)` | Whose signature counts: the owner. `$(cat owner-did.txt)` puts the DID from Step 2 here. A root can also share part of its permission with others. |
| `--target customers` | The name callers sign for. It is the name of this server. |
| `--action read_customer` | The only action allowed: the tool `read_customer`. |
| `--resource customers` | The only thing it may act on: `customers` and everything under it, such as `customers/42`. |

Expected output:

```
Wrote vouch-policy.json
   Who may call: anyone with a grant from did:key:z6Mkj1XegBmfSJQPd9a9QKGJXK7SnG6rkBMwMybh6VM54UR6
   What they may do: what their grant allows, within the rules in vouch-policy.json
   Start your server in this folder. It reads the file by itself.
   Then give each agent a grant, signed as did:key:z6Mkj1XegBmfSJQPd9a9QKGJXK7SnG6rkBMwMybh6VM54UR6:
   vouch delegate --to AGENT_DID --action read_customer --target customers --resource customers --out grant.json
```

You do not need the last line for this lesson. Step 6 shares a permission from Python instead. To choose how long the grant this command makes works, add an option such as `--valid-for 8h` to the command. In code a grant lasts 5 minutes unless you give `valid_seconds`; `vouch delegate` gives 1 hour unless you give `--valid-for`.

Open `vouch-policy.json` to see what it wrote:

```json
{
  "$schema": "https://vouch-protocol.com/schemas/vouch-policy-1.json",
  "version": 1,
  "description": "Callers need a grant from one of trust.roots, and may do what the grant allows, within these rules. Check it with: vouch policy check",
  "target": "customers",
  "trust": {
    "roots": [
      "did:key:z6Mkj1XegBmfSJQPd9a9QKGJXK7SnG6rkBMwMybh6VM54UR6"
    ]
  },
  "credential": {
    "maxLifetime": "1h"
  },
  "rules": [
    {
      "did": "*",
      "allow": [
        {
          "action": "read_customer",
          "resource": "customers/**"
        }
      ]
    }
  ]
}
```

What the parts mean:

| Part | What it means |
|---|---|
| `trust.roots` | Whose signature counts: the owner, and anyone the owner gives a grant to. |
| `rules` | The allow-list: what may be done. Anything not on it is refused. |
| `"did": "*"` | This rule is for every caller. `*` means "everyone", not "allow everything". |
| `"customers/**"` | `customers` and everything under it. `**` means any number of levels. |
| `credential.maxLifetime` | A signature is good for one hour at most. |

You may see `trust.issuers` on other pages. It lists identities that may call on their own, with no grant. This lesson does not need it.

**The allow-list limits everyone, roots included.** Being a root says whose signature counts. It does not lift the allow-list. The owner can read customers and cannot delete them, because the rules do not allow deleting. A permission the owner shares can only make that smaller, never larger.

Now tell the server the owner's second public key:

```bash
vouch trust --mldsa-key "$(cat owner-did.txt)=$(cat owner-mldsa.txt)"
```

Expected output:

```
Pinned: the ML-DSA key of did:key:z6MkikYnEgLParK9q2t7RseJVuUgLyy2eTJXQnb9rXzFGSMe (vouch-policy.json)
```

This adds both of the owner's public keys under `trust.keys` in `vouch-policy.json`. To pin a key means to write it down as the one to check against.

## Step 4: Write the server

Save this as `server.py`:

```python
from vouch.guard.mcp import FastMCP  # Vouch Protocol: an MCP server that checks every call

mcp = FastMCP("customers")  # Vouch Protocol: reads vouch-policy.json, once, as it starts

CUSTOMERS = {"42": "Ada Lovelace", "7": "Alan Turing"}  # a pretend database


@mcp.tool(resource="customers/{customer_id}")  # Vouch Protocol: resource= names what the call acts on
def read_customer(customer_id: str) -> str:
    """Read one customer."""
    return CUSTOMERS.get(customer_id, "no such customer")


@mcp.tool(resource="customers/{customer_id}")
def delete_customer(customer_id: str) -> str:
    """Delete one customer."""
    CUSTOMERS.pop(customer_id, None)
    return f"deleted customer {customer_id}"


if __name__ == "__main__":
    mcp.run()  # ordinary MCP: answer calls on stdin and stdout
```

Which lines are which:

| Line | Vouch Protocol or ordinary MCP |
|---|---|
| `from vouch.guard.mcp import FastMCP` | Vouch Protocol. It takes the place of `from mcp.server import MCPServer` (MCP 2.x) or `from mcp.server.fastmcp import FastMCP` (MCP 1.x). Every tool on this server now needs a signed call. |
| `mcp = FastMCP("customers")` | Ordinary MCP, plus one thing: it reads `vouch-policy.json` here. |
| `@mcp.tool(...)` and the two functions | Ordinary MCP tools. |
| `resource="customers/{customer_id}"` | Vouch Protocol. For customer 42, the call acts on `customers/42`. That is what the rules match and what a caller signs. |
| `mcp.run()` | Ordinary MCP. |

**The server reads the rules only when it starts.** If you change `vouch-policy.json`, stop the server and start it again. Until then it keeps the old rules. In this lesson each run of `client.py` starts a new server, so every run reads the file again. A server your AI assistant started keeps running, so restart it after a change.

You do not run `server.py` yourself. The client in Step 5 starts it.

## Step 5: Four calls

The client starts the server, then makes four calls. Save this as `client.py`:

```python
import asyncio
import sys

from mcp import ClientSession, StdioServerParameters  # ordinary MCP
from mcp.client.stdio import stdio_client  # ordinary MCP

from vouch import AgentIdentity  # Vouch Protocol
from vouch.keys.store import EncryptedFileKeyStore  # Vouch Protocol

owner = AgentIdentity.from_store(open("owner-did.txt").read(), EncryptedFileKeyStore(password="lesson-only"))


def signed(tool, customer_id):
    """Vouch Protocol: the owner signs this one call, and the call carries it."""
    credential = owner.sign(action=tool, target="customers", resource=f"customers/{customer_id}")
    return {"com.vouch-protocol/credential": credential}


async def main():
    server = StdioServerParameters(command=sys.executable, args=["server.py"])  # ordinary MCP: start server.py
    async with stdio_client(server) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        one = {"customer_id": "42"}

        answer = await session.call_tool("read_customer", one)
        print("1. read, not signed:", answer.content[0].text, flush=True)

        answer = await session.call_tool("read_customer", one, meta=signed("read_customer", "42"))
        print("2. read, signed:", answer.content[0].text, flush=True)

        answer = await session.call_tool("delete_customer", one, meta=signed("delete_customer", "42"))
        print("3. delete, signed:", answer.content[0].text, flush=True)

        answer = await session.call_tool("read_customer", one, meta=signed("read_customer", "42"))
        print("4. read again:", answer.content[0].text, flush=True)


asyncio.run(main())
```

| New thing | What it does |
|---|---|
| `AgentIdentity.from_store(did, EncryptedFileKeyStore())` | Loads the owner's identity that Step 2 saved. |
| `owner.sign(action=..., target=..., resource=...)` | Signs one call: this tool, on this server, for this customer. The signed result is called a credential. |
| `{"com.vouch-protocol/credential": credential}` | Where the credential travels: in the call's `meta`, out of the model's sight. |
| `StdioServerParameters`, `stdio_client`, `ClientSession`, `call_tool` | Ordinary MCP: start the server and call its tools. |

Run it:

```bash
python client.py
```

Expected output:

```
Vouch Protocol: guarding 'customers' (target=customers, policy=vouch-policy.json, issuers=1, roots=1, chain=required, replay=memory)
DENY   -  sha256:1378d25409ea9f86  sha256:09eccda431d8865a args=sha256:1869d7833cb920d1  no credential
1. read, not signed: {"error":"refused","reason":"no credential","tool":"read_customer","help":"This server only accepts signed requests. Sign this one and send it again, or tell the user if you cannot sign."}
ALLOW  did:key:z6MkikYnEgLParK9q2t7RseJVuUgLyy2eTJXQnb9rXzFGSMe  read_customer  customers/42 args=sha256:1869d7833cb920d1
2. read, signed: Ada Lovelace
DENY   did:key:z6MkikYnEgLParK9q2t7RseJVuUgLyy2eTJXQnb9rXzFGSMe  sha256:f104742c3ad012e4  sha256:09eccda431d8865a args=sha256:1869d7833cb920d1  no matching rule
Vouch Protocol: a call to the listed tool 'delete_customer' was refused: no rule in the policy (/home/you/vouch-lesson/vouch-policy.json) allows it for the caller. If it should be allowed, add the action 'delete_customer' to a rule for that identity there
3. delete, signed: {"error":"refused","reason":"no matching rule","tool":"delete_customer","help":"This tool exists, but the server's policy does not allow this identity to use it on this target. Ask the owner of this server whether it should be allowed."}
ALLOW  did:key:z6MkikYnEgLParK9q2t7RseJVuUgLyy2eTJXQnb9rXzFGSMe  read_customer  customers/42 args=sha256:1869d7833cb920d1
4. read again: Ada Lovelace
```

How to read it:

- The lines with `ALLOW` and `DENY` come from the server. Each call gets one. The first line says the server read `vouch-policy.json` as it started. A refused line shows short codes (`sha256:...`) in place of the tool and customer names.
- The numbered lines come from the client.
- Call 1 has no signature, so the reason is `no credential`.
- Call 3 is signed, by the owner, and is still refused. The reason is `no matching rule`: the signature was fine, and the rules do not allow deleting. So the reason tells you which one went wrong.
- Call 4 shows customer 42 is still there.

A refusal also has a `help` line in plain words. For call 3 it says the tool exists and the policy does not allow it. The server can say that because a client asked, as `client.py` does, and that client can see `delete_customer` in the server's tool list.

If your own code calls the server object directly, as `mcp.call_tool(...)`, no client asks. The server cannot tell which tools the caller may see, so it gives the general help instead. The reason, `no matching rule`, is the same both ways.

## Step 6: Share a smaller permission

The owner can let a helper agent do part of what the owner may do. This is called a grant. Here the owner shares one thing: reading customer 42. Each grant here passes `valid_seconds=3600`, one hour, because a grant made in code lasts only 5 minutes, which is short when you read a lesson step by step.

The helper needs an identity of its own, and the server needs the helper's second public key to check its signature. Save this as `make_helper.py`:

```python
from vouch import AgentIdentity
from vouch.keys.store import EncryptedFileKeyStore

helper = AgentIdentity(store=EncryptedFileKeyStore(password="lesson-only"))
open("helper-did.txt", "w").write(helper.did)
open("helper-mldsa.txt", "w").write(helper.signer.public_key_mldsa_multikey())
print("helper:", helper.did)
```

Run it, then pin the helper's key:

```bash
python make_helper.py
vouch trust --mldsa-key "$(cat helper-did.txt)=$(cat helper-mldsa.txt)"
```

Pinning a key gives the helper no permission. It only lets the server check the helper's signature.

Save this as `helper.py`:

```python
import asyncio
import sys

from mcp import ClientSession, StdioServerParameters  # ordinary MCP
from mcp.client.stdio import stdio_client  # ordinary MCP

from vouch import AgentIdentity  # Vouch Protocol
from vouch.keys.store import EncryptedFileKeyStore  # Vouch Protocol

store = EncryptedFileKeyStore(password="lesson-only")
owner = AgentIdentity.from_store(open("owner-did.txt").read(), store)
helper = AgentIdentity.from_store(open("helper-did.txt").read(), store)

# The owner shares one thing: reading customer 42.
grant = owner.delegate(
    action="read_customer",
    target="customers",
    resource="customers/42",
    to=helper.did,
    valid_seconds=3600,  # one hour
)


def signed(tool, customer_id, under):
    """Vouch Protocol: the helper signs this one call, under a grant."""
    credential = helper.sign(
        action=tool,
        target="customers",
        resource=f"customers/{customer_id}",
        parent_credential=under,
    )
    return {"com.vouch-protocol/credential": credential}


async def main():
    server = StdioServerParameters(command=sys.executable, args=["server.py"])  # ordinary MCP: start server.py
    async with stdio_client(server) as (read, write), ClientSession(read, write) as session:
        await session.initialize()

        answer = await session.call_tool(
            "read_customer", {"customer_id": "42"}, meta=signed("read_customer", "42", grant)
        )
        print("5. helper reads customer 42:", answer.content[0].text, flush=True)

        try:
            signed("read_customer", "7", grant)
        except ValueError as problem:
            print("6. helper reads customer 7: not signed:", problem, flush=True)

        try:
            signed("delete_customer", "42", grant)
        except ValueError as problem:
            print("7. helper deletes customer 42: not signed:", problem, flush=True)

        # The owner shares delete too. The rules still do not allow it.
        wider = owner.delegate(
            action="delete_customer",
            target="customers",
            resource="customers",
            to=helper.did,
            valid_seconds=3600,
        )
        answer = await session.call_tool(
            "delete_customer", {"customer_id": "42"}, meta=signed("delete_customer", "42", wider)
        )
        print("8. helper deletes, with a grant for it:", answer.content[0].text, flush=True)


asyncio.run(main())
```

| New thing | What it does |
|---|---|
| `from_store(..., store)` | Loads the owner and the helper. No rule names the helper. Its permission comes from the grant. |
| `owner.delegate(..., to=helper.did)` | The owner signs a grant: the helper may read customer 42, and nothing else. |
| `parent_credential=grant` | The helper signs under that grant. The server checks the helper's signature, the grant, and that the grant came from a root. |

Run it:

```bash
python helper.py
```

Expected output (your DIDs will be different):

```
Vouch Protocol: guarding 'customers' (target=customers, policy=vouch-policy.json, issuers=2, roots=1, chain=required, replay=memory)
Vouch Protocol: the post-quantum proof of the grant from did:key:z6MkikYnEgLParK9q2t7RseJVuUgLyy2eTJXQnb9rXzFGSMe was not checked here, because that issuer's key is not at hand. Whoever receives the call checks it.
ALLOW  did:key:z6MkpeKGQd8dp3wTSWJFGujr9up1CCh2ey7waR3HoxYL9N7J  read_customer  customers/42 args=sha256:1869d7833cb920d1
5. helper reads customer 42: Ada Lovelace
6. helper reads customer 7: not signed: Delegation violates resource-narrowing rule: child resource 'customers/7' is not a sub-resource of parent 'customers/42'. You asked to sign for 'customers/7', and the grant you sign under covers only 'customers/42'. Sign for a resource inside the grant, or ask whoever gave you the grant for a wider one
7. helper deletes customer 42: not signed: Delegation violates the non-expansion rule: the child is broader than the parent grant on 'action'. This asks for more than the grant you sign under allows, on 'action'. Ask for no more than the grant allows, or ask whoever gave you the grant for a wider one
Vouch Protocol: the post-quantum proof of the grant from did:key:z6MkikYnEgLParK9q2t7RseJVuUgLyy2eTJXQnb9rXzFGSMe was not checked here, because that issuer's key is not at hand. Whoever receives the call checks it.
DENY   did:key:z6MkpeKGQd8dp3wTSWJFGujr9up1CCh2ey7waR3HoxYL9N7J  sha256:f104742c3ad012e4  sha256:09eccda431d8865a args=sha256:1869d7833cb920d1  no matching rule
Vouch Protocol: a call to the listed tool 'delete_customer' was refused: no rule in the policy (/home/you/vouch-lesson/vouch-policy.json) allows it for the caller. If it should be allowed, add the action 'delete_customer' to a rule for that identity there
8. helper deletes, with a grant for it: {"error":"refused","reason":"no matching rule","tool":"delete_customer","help":"This tool exists, but the server's policy does not allow this identity to use it on this target. Ask the owner of this server whether it should be allowed."}
```

How to read it:

- The "was not checked here" line comes from the helper's side. The helper does not hold the owner's second key. The server does, and it checks it.
- Call 5: the helper reads customer 42, which the owner shared.
- Calls 6 and 7: customer 7 and deleting were not shared, so the helper cannot even sign them. Nothing is sent.
- Call 8: the owner shares deleting too, and the server still refuses. The rules do not allow deleting, for anyone. A grant can only make a permission smaller.

You now have a server that checks every call, and rules that hold for everyone.

## If you see this

| You see | What it means | What to do |
|---|---|---|
| `ModuleNotFoundError: No module named 'mcp'`, ending with `pip install "vouch-protocol[mcp]"` | The MCP part was not installed. | Run `pip install "vouch-protocol[mcp]"`, with the quotes. |
| `error: externally-managed-environment` | Your system Python does not allow installs. | Make and activate a private environment, as in Step 1. |
| `ensurepip is not available` when you make the environment | On Ubuntu and Debian, the part of Python that makes environments is a separate package. | Install the package the message names, such as `sudo apt install python3.12-venv`, then do Step 1 again. |
| `vouch: command not found` | The environment is not active in this terminal. | Run `source .venv/bin/activate` again. |
| `Error: vouch-policy.json already exists` | You ran Step 3 before. | Add `--force` to replace the file, then run the `vouch trust` commands again. |
| `PolicyError: no policy file` | The server cannot find `vouch-policy.json`. | Run the client in the folder that has the file, or do Step 3. |
| `"reason":"no credential"` | The call carried no signature. | Sign the call and send it in `meta`, as in Step 5. |
| `"reason":"no matching rule"` | The signature is fine, and the rules do not allow this action on this resource. | Allow it in the rules, then restart the server. |
| `"reason":"credential does not match request"` | The call was signed for something else: another tool, another customer, or another target. The `detail` says which. | Sign for exactly this call. The target is the `--target` name. |
| `"reason":"untrusted issuer"` | The signer is not a root and has no grant from one. | Sign as the owner, or under the owner's grant. |
| `"reason":"credential did not verify"` | A signature could not be checked. Often the server was not given the signer's second public key. | Run the `vouch trust --mldsa-key` command for that signer, then start the server again. |
| `"reason":"credential already used"` | Each credential works once. | Sign again for each call. |
| `Delegation violates ...` when signing | The grant does not cover this call. | Ask the owner for a grant that covers it. |
| You changed the rules and nothing changed | The server reads the rules only when it starts. | Stop the server and start it again. |

## Next

- [A protected MCP server](https://vouch-protocol.org/help/#protected-mcp-server): more about the server side, such as servers on the web and tools that need no signature.
- [The policy file](https://vouch-protocol.org/help/#policy-file): every part of `vouch-policy.json`.
- [Delegation chains](https://vouch-protocol.org/help/#delegation-chains): a helper that shares part of its grant with another helper.
