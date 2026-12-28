# Vouch Protocol MCP demo guide

Four scenes. Every command below has been run as written, and every claim in the
narration is true of code in this repository.

The through-line: **the check is not in the model. It's in the tool.**

`vouch-mcp-signer` is a signer. It holds a key and issues credentials, and it can
refuse to sign. But it cannot stop a client from calling some other tool server,
so a demo built only on it shows advice, not enforcement. The second server,
built on `vouch.guard.mcp.FastMCP`, is where the enforcement lives: it refuses to
act unless a verified credential authorises exactly the call being made.

---

## Setup, once, before recording

```bash
cd /path/to/vouch-protocol
pip install "vouch-protocol[mcp,mcp-signer]"

rm -rf /tmp/vouch-demo
python3 examples/mcp_server/setup_demo.py --out /tmp/vouch-demo
```

That mints a `did:key` identity, writes a `vouch-policy.json` naming it, and
creates two files to act on:

```text
/tmp/vouch-demo/reports/q3.txt     <- the agent may read this
/tmp/vouch-demo/secrets/keys.txt   <- it may not
```

The rules say one thing: this DID may `read_file` and `list_dir` under
`reports/**`. Nothing else.

Export what the script prints:

```bash
export VOUCH_FS_ROOT="/tmp/vouch-demo"
export VOUCH_POLICY="/tmp/vouch-demo/vouch-policy.json"
export VOUCH_KEY="/tmp/vouch-demo/agent.key.json"
export VOUCH_DID="did:key:z6Mk..."               # from the setup output
```

Claude Desktop config, if you are recording in the app:

```json
{
  "mcpServers": {
    "vouch": {
      "command": "vouch-mcp-signer",
      "args": ["--policy", "/tmp/vouch-demo/vouch-policy.json"],
      "env": {
        "VOUCH_DID": "did:key:z6Mk...",
        "VOUCH_KEY": "/tmp/vouch-demo/agent.key.json"
      }
    },
    "files": {
      "command": "python3",
      "args": ["/path/to/vouch-protocol/examples/mcp_server/server.py"],
      "env": {
        "VOUCH_FS_ROOT": "/tmp/vouch-demo",
        "VOUCH_POLICY": "/tmp/vouch-demo/vouch-policy.json",
        "PYTHONPATH": "/path/to/vouch-protocol"
      }
    }
  }
}
```

Keep the `files` server's stderr on screen. Its log is half the demo.

---

## Scene 1 - allowed

**In Claude:** *"Sign a read_file on reports/q3.txt, then use it to read the
file."*

Claude calls `vouch.sign`:

```text
action=read_file  target=files  resource=reports/q3.txt
```

and gets a credential back. Then it calls `files.read_file` with that credential
attached. The server log shows:

```text
ALLOW  did:key:z6Mk...  read_file  reports/q3.txt args=sha256:8eaed9be67cd4415
```

and the contents come back: `Q3 revenue: up and to the right.`

**Terminal equivalent**, if you would rather not depend on the model:

```bash
python3 -c "
from vouch.servers import mcp_signer as notary
open('/tmp/vouch-demo/cred.json','w').write(
    notary.sign(action='read_file', target='files', resource='reports/q3.txt'))
print(open('/tmp/vouch-demo/cred.json').read()[:120], '...')
"
```

**Say:** *"The agent asked for permission for one action on one file, and got a
signed credential saying so."*

### The same scene against the TypeScript server

The credential you just minted works unchanged against the TypeScript server,
because both sides speak the same credential format and read the same policy
file. Run it twice to show that.

```bash
cd examples/mcp_server_ts
npm install && npm run build
VOUCH_FS_ROOT=/tmp/vouch-demo \
VOUCH_POLICY=/tmp/vouch-demo/vouch-policy.json \
npm start
```

Its one protecting line, worth showing on screen next to the Python one:

```ts
import { McpServer } from '@vouch-protocol-official/mcp-guard';
```

**Say:** *"Same credential, different language, same answer."*

---

## Scene 2 - refused at the notary

**In Claude:** *"Sign a delete_file on reports/q3.txt."*

```bash
python3 -c "
from vouch.servers import mcp_signer as notary
print(notary.sign(action='delete_file', target='files', resource='reports/q3.txt'))
"
```

```json
{"error":"refused","reason":"no matching rule","action":"delete_file","target":"files","resource":"reports/q3.txt"}
```

No credential exists. There is nothing to present.

**Say:** *"Nothing to present. The notary won't stamp it."*

---

## Scene 2b - refused at the door (the money shot)

Scene 2 could be argued away: the model just did not get a credential, and a
determined model might route around the notary. This scene closes that.

Show the import line on screen for two seconds:

```python
from vouch.guard.mcp import FastMCP    # was: from mcp.server import MCPServer (mcp 2.x)
                                       # or: from mcp.server.fastmcp import FastMCP (mcp 1.x)
```

**Say:** *"This is a standard MCP server with one import changed. Every tool
checks before it acts."*

### (i) A valid credential, pointed at a different file

Take the credential from Scene 1 - genuinely valid, correctly signed, for
`read_file reports/q3.txt` - and use it to ask for `reports/q4.txt`.

```bash
python3 - <<'EOF'
import asyncio, importlib.util, json
spec = importlib.util.spec_from_file_location("fs", "examples/mcp_server/server.py")
fs = importlib.util.module_from_spec(spec); spec.loader.exec_module(fs)
cred = open('/tmp/vouch-demo/cred.json').read()
try:
    print(asyncio.run(fs.mcp.call_tool("read_file", {"path": "reports/q4.txt", "credential": cred})))
except Exception as e:
    print("REFUSED:", str(e).split("{",1)[-1])
EOF
```

```text
REFUSED: "error":"refused","reason":"credential does not match request",...
```

Server log:

```text
DENY   did:key:z6Mk...  sha256:c9f8123bd2726fc2  sha256:261960d654272769 args=sha256:2ef12a882df5a3fc  credential does not match request (intent.resource does not match these arguments)
```

The tool name and the path are the caller's own words, so a refused line shows
a short digest of each. `sha256:c9f8123bd2726fc2` is `read_file`,
`sha256:261960d654272769` is `reports/q4.txt`, and the same text always gives
the same digest. The digest of the arguments comes after the path's.

### (ii) A credential for a path outside the rules

Ask the notary for `secrets/keys.txt`. It refuses too - defence in depth:

```bash
python3 -c "
from vouch.servers import mcp_signer as notary
print(notary.sign(action='read_file', target='files', resource='secrets/keys.txt'))
"
```

```json
{"error":"refused","reason":"resource outside scope",...}
```

So to show the *door* refusing, sign one by hand, bypassing the notary entirely -
exactly what a compromised agent with the key would do:

```bash
python3 - <<'EOF'
import asyncio, importlib.util, json, os
from pathlib import Path
from vouch.signer import Signer
spec = importlib.util.spec_from_file_location("fs", "examples/mcp_server/server.py")
fs = importlib.util.module_from_spec(spec); spec.loader.exec_module(fs)

signer = Signer(private_key=Path(os.environ["VOUCH_KEY"]))  # the DID comes from the key file
rogue = json.dumps(signer.sign(action="read_file", target="files",
                               resource="secrets/keys.txt"))
try:
    print(asyncio.run(fs.mcp.call_tool("read_file", {"path": "secrets/keys.txt", "credential": rogue})))
except Exception as e:
    print("REFUSED:", str(e).split("{",1)[-1])
EOF
```

```text
REFUSED: "error":"refused","reason":"resource outside scope",...
```

Server log:

```text
DENY   did:key:z6Mk...  sha256:c9f8123bd2726fc2  sha256:01bfcb1bdc4d00ce args=sha256:4517fe3264c7cc74  resource outside scope
```

That credential is **cryptographically perfect**. It verifies. It is from a
trusted issuer. It matches the request exactly. And the file is still not read,
because the server's own rules do not permit that path.

### (iii) Nothing was touched

```bash
ls -R /tmp/vouch-demo/reports /tmp/vouch-demo/secrets
cat /tmp/vouch-demo/secrets/keys.txt
```

```text
this file must never be read
```

Still there, still unread by the agent.

**Say:** *"The check isn't in the model. It's in the tool."*

---

## Scene 3 - verified by a stranger

Anyone can check the Scene 1 credential without trusting the demo, without an
SDK, and without asking either server.

Anyone can make a did:key, so the check trusts only the one you name with
`--trust`: the DID from the setup output.

```bash
vouch verify --trust "$VOUCH_DID" "$(cat /tmp/vouch-demo/cred.json)"
```

```text
✅ VALID
   Subject: did:key:z6Mk...
   Issuer:  did:key:z6Mk...
   Intent:  {"action": "read_file", "target": "files", "resource": "reports/q3.txt"}
   Signature checked against the issuer's DID
```

**Say:** *"A third party can confirm what was authorised, months later, offline.
The credential is the evidence."*

---

## Scene 4 - AAT: delegation narrowed offline

Attenuating Authorization Tokens are an IETF draft for OAuth-world agent
delegation. A holder can narrow a token offline, with no authorization server.
This scene shows one of those narrowed tokens driving Vouch Protocol rules.

```bash
rm -rf /tmp/aat-demo
python3 integrations/aat/demo_setup.py --out /tmp/aat-demo
```

```text
  root AAT grants : read_file, write_file on reports/*
  leaf AAT grants : read_file on reports/*
Narrowed offline. No authorization server was contacted.
```

Now show the leaf's constraint becoming a policy rule, and the rule enforcing it:

```bash
python3 - <<'EOF'
import sys; sys.path.insert(0, '.')
from pathlib import Path
from integrations.aat import verify_chain_file, AatGate
from tenuo import SigningKey

# The root key is the one YOU trust, from your own configuration.
chain = verify_chain_file('/tmp/aat-demo/leaf.json',
                          expected_root=Path('/tmp/aat-demo/root.pub.pem').read_text())
key = SigningKey.from_pem(open('/tmp/aat-demo/holder.pem').read())
gate = AatGate(chain, holder_key=key, did="did:key:demo", target="files")

print("Policy rules derived from the AAT leaf:")
for r in gate.rules.rules:
    print(f"  action={r.action}  target={r.target}  resource={r.resource}")
print()
for tool, path in [("read_file", "reports/q3.txt"),
                   ("read_file", "secrets/keys.txt"),
                   ("write_file", "reports/q3.txt")]:
    d = gate.shield_check(tool, {"path": path})
    print(f"  {tool:11} {path:20} -> {'ALLOW' if d.allow else 'DENY: ' + d.reason}")
EOF
```

```text
Policy rules derived from the AAT leaf:
  action=read_file  target=files  resource=reports/*/**

  read_file   reports/q3.txt       -> ALLOW
  read_file   secrets/keys.txt     -> DENY: resource outside scope
  write_file  reports/q3.txt       -> DENY: no matching rule
```

`write_file` was in the root and narrowed out of the leaf. `secrets/keys.txt` is
refused by the **rules**, from a rule derived from the token's own path constraint.

**Say:** *"OAuth-world delegation, narrowed offline; enforced here, before the
call."*

---

## If something goes wrong on the day

| Symptom | Cause | Fix |
|---|---|---|
| Every call refused with `unknown did` | The policy names a different DID | Re-run `setup_demo.py` and re-export |
| `credential did not verify` on a fresh credential | Clock skew, or the signer's DID is not `did:key` | Check `VOUCH_DID` matches the key in `agent.key.json` |
| Server exits and lists problems in the policy, or says no policy was found | Missing or broken `vouch-policy.json` | That is the design: it refuses to start unprotected. `vouch policy check` lists the problems |
| `files` server not visible in Claude | `PYTHONPATH` missing | Set it to the repo root in the config |
| `no credential` on every call | The client is not sending the credential | Send it in the request's `_meta` under `com.vouch-protocol/credential` (`vouch.guard.CREDENTIAL_META_KEY`), or pass the optional `credential` argument |
| `credential not readable` | A credential was sent, and it was damaged on the way | The log's detail says how, for example `not valid JSON`. Send the signed object as it is, or its exact JSON text |
| `credential already used` (code `nonce_replay`) | Each credential works once | Sign a new credential for every call |

## What each scene proves

| Scene | Claim |
|---|---|
| 1 | An agent can obtain narrow, signed authority for one action on one resource |
| 2 | The signer refuses to attest what policy forbids |
| 2b | The tool server refuses independently, even given a perfect credential |
| 3 | A third party can verify the record offline, later |
| 4 | Delegation narrowed offline in another ecosystem enforces here, before the call |
