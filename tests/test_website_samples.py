"""
The Python samples on the website, checked against the code.

Every sample is run, each in its own folder with a temporary home. A sample that
is one step of a guide gets what the page set up before it: the earlier samples
of the same entry, a saved identity and a policy file as the page's commands make
them, and the names in website_samples/setup.py. A sample that needs a server or
a cloud account is not run; its imports and calls are still checked, as are
those of every other sample. The four knowledge copies hold the same samples
for signed records and authority states; those are checked the same way.
"""

from __future__ import annotations

import ast
import builtins
import importlib
import inspect
import os
import re
import shutil
import subprocess
import sys
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set

import pytest

from tests.website_samples.setup import SETUP
from vouch.crypto import multikey

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "website" / "src" / "app"

#: Files with ```python blocks in their text.
FENCED = ["concepts/concepts-data.ts", "help/help-data.ts", "faq/faq-data.ts"]

#: The knowledge an AI assistant answers from, in its four copies.
KNOWLEDGE = [
    "website-agent/backend/knowledge",
    "claude-skill/skills/vouch-protocol/reference",
    "openai-gpt/knowledge/vouch-knowledge.md",
    "gemini-gem/knowledge/vouch-knowledge.md",
]
#: What the samples taken from them hold.
SIGNED_RECORDS = (
    "sign_authority_state(",
    "AuthorityEpochs(",
    "signed_export(",
    "signed_head(",
    "BudgetVerifier(",
    "verify_mandate_within_budget(",
    "verify_commitment_reasons(",
    "verify_attestation_reasons(",
    "verify_capability(",
    "verify_inference_provenance(",
    "check_inclusion(",
    "ReputationLedger(",
    "evaluate_reputation(",
    "verify_reputation_proof(",
    "verify_tool(",
)
#: What the log says when a sample leaves out a signature or a key.
REFUSED = "so the record is refused"

#: text only that sample holds -> what it needs that a test run cannot give it.
NEEDS = {
    "vitals.example.com": "a running vitals service",
    "127.0.0.1:8088": "a running vitals service",
    "revocation.vouch-protocol.com": "the network",
    "call(session": "a session with a running MCP server",
    ".call(session, ": "a session with a running MCP server",
    "session.call_tool(": "a session with a running MCP server",
    "call_tool(": "a session with a running MCP server",
    "vitals_services=[...]": "the vitals services, written as ... in the sample",
    "{...}": "the server settings, written as ... in the sample",
    "SignEachCall(session": "a session with a running MCP server",
    "AWSKMSProvider(": "an AWS account",
    "GCPKMSProvider(": "a Google Cloud account",
    "redis.from_url": "a Redis server",
    "spiffe.fetch_svid()": "a SPIFFE agent",
    "spiffe.SpiffeBindings(": "the SPIFFE bindings and certificates of a workload",
    "spiffe.PeerCertificate(": "the SPIFFE bindings and certificates of a workload",
    "/etc/vouch/agent.json": "the key file the server keeps in /etc",
    "publish_to(tools, vitals)": "the running guards and vitals services of a fleet",
    'model="gemini-robotics-er-2': "a Gemini API key",
    "genai.Client(": "a Gemini API key",
    "session.receive()": "a Gemini Live session",
    "session.send_realtime_input(": "a Gemini Live session",
}

#: text only a faulty sample holds -> the fault, for a fix that waits on another
#: change to the same page. The fixed sample no longer holds the text, so it runs.
PENDING = {
    'LOG_ID = "https://log.example.net/pacing"': "a trusted log takes no ML-DSA key yet",
    'scope=scope["physicalScope"]': "verify returns the physical scope itself",
    "ok, passport = verify(current_credential())": "the signer's did:key has to be trusted",
}

#: What the samples on two signatures have made before: a signer, and a ledger
#: with one receipt.
_PARTY = (
    "from vouch import Signer\n"
    "from vouch.identity.root_of_trust import generate_did_key_identity\n"
    "agent = Signer.from_keypair(generate_did_key_identity())\n"
)
_REPUTATION = _PARTY + (
    "from datetime import datetime, timezone\n"
    "from vouch.profiles.reputation.disputes import build_dispute, build_dispute_resolution\n"
    "from vouch.profiles.reputation.ledger import ReputationLedger\n"
    "from vouch.profiles.reputation.portability import build_reputation_proof\n"
    "from vouch.profiles.reputation.receipts import build_state_receipt\n"
    "shop, registry_signer, arbiter_signer = ("
    "Signer.from_keypair(generate_did_key_identity()) for _ in range(3))\n"
    "agent_did, verifier_did = agent.did, 'did:web:verifier.example.com'\n"
    "identities = {shop.did: shop}\n"
    "state_receipt = build_state_receipt(shop, agent=agent_did, interaction_id='1', "
    "action='pay', result='success')\n"
    "ledger = ReputationLedger(resolver=identities.get)\n"
    "ledger.append(state_receipt)\n"
    "score = ledger.score(agent_did)\n"
    "snapshot = ledger.snapshot(registry_signer, agent_did)\n"
    "received_at = datetime.now(timezone.utc)\n"
    "predicates = [{'path': 'composite', 'op': '>=', 'value': 1}]\n"
    "proof = build_reputation_proof(registry_signer, agent_did, score, "
    "predicates=predicates, audience=verifier_did)\n"
    "dispute = build_dispute(agent, receipt=state_receipt, reason='wrong')\n"
    "resolution = build_dispute_resolution(arbiter_signer, dispute=dispute, upheld=True)\n"
)

#: text only that sample holds -> setup of its own, where the shared names differ.
OWN_SETUP = {
    "verify_inference_provenance(cred, agent)": _PARTY,
    "log_operator = Signer.from_keypair(": _PARTY,
    "resolver=identities.get": _REPUTATION,
    'policy_for_stakes("high"), subject=agent_did, public_key=': _REPUTATION,
    "verify_reputation_proof(proof, registry_signer": _REPUTATION,
    # The page runs `vouch init` alone first, and this program writes the policy itself.
    "you = sys.argv[1]": "import os\nos.remove('vouch-policy.json')\n",
    # The helper samples of the FAQ and the guide, with or without post_quantum=False (the default).
    'lead.helper(actions=["look_up_customer"], parent_credential=card': (
        "from vouch import AgentIdentity, Guard\n"
        "from vouch.job import MemoryJobStore\n"
        "from vouch.policy import Rules\n"
        "owner, lead = AgentIdentity(persist=False), AgentIdentity(persist=False)\n"
        "store = MemoryJobStore()\n"
        "card = owner.job_card('Look up 20 customers', to=lead.did, "
        "tools=[{'name': 'look_up_customer', 'arguments': ['customer_id']}], target='shop', "
        "approve=lambda screen, body: True, store=store)\n"
        "guard = Guard(Rules(target='shop', roots=[owner.did])"
        ".trust_key(owner.did, owner.signer.get_public_key_multikey(), "
        "owner.signer.public_key_mldsa_multikey())"
        ".allow('look_up_customer', resource='job:*/*'), job_store=store, audit=False)\n"
        "def look_up_customer(customer_id):\n    return customer_id"
    ),
    'sign_intent("read_file", target="files"': (
        "from vouch import AgentIdentity\n"
        "owner = AgentIdentity(persist=False)\n"
        "grant = owner.delegate(action='read_file', target='files', resource='reports', "
        "to=AgentIdentity.load().did)"
    ),
    "AuthorityEpochs({authority_did: {": (
        "authority_key = authority.get_public_key_multikey()\n"
        "authority_mldsa_key = authority.public_key_mldsa_multikey()"
    ),
    # The shop's server: it takes a body whose credential covers the rest of it.
    'json={**body, "vouchProtocol": {"credential": credential}}': (
        "class requests:\n"
        "    @staticmethod\n"
        "    def post(url, json):\n"
        "        from vouch.guard import http_resource\n"
        "        sent = json.pop('vouchProtocol')['credential']\n"
        "        intent = sent['credentialSubject']['intent']\n"
        "        assert intent['resource'] == http_resource('POST', url, json)"
    ),
    "guard.revoke(": "from vouch import Guard\nguard = Guard('vouch-policy.json')",
    "sign_reasoned_action(": (
        "from vouch import AgentIdentity\n"
        "agent = AgentIdentity(persist=False).signer\n"
        "agent_pub = agent.get_public_key_multikey()"
    ),
    "build_route_record(did=did": (
        "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
        "from vouch.did.key import did_key_from_ed25519_public\n"
        "private_key = Ed25519PrivateKey.generate()\n"
        "did = did_key_from_ed25519_public(private_key.public_key().public_bytes_raw())"
    ),
    "sign_image_native(": (
        "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
        "from vouch.did.key import did_key_from_ed25519_public\n"
        "private_key = Ed25519PrivateKey.generate()\n"
        "did = did_key_from_ed25519_public(private_key.public_key().public_bytes_raw())"
    ),
    'load_identity("did:web:root.example"': (
        "from vouch.keys import KeyManager, generate_identity\n"
        "password = 'correct horse battery staple'\n"
        "KeyManager().create_identity(generate_identity(domain='root.example'), password)"
    ),
    'guard.revoke(Path("grant.json"))': (
        "import json\nfrom vouch import AgentIdentity, Guard\n"
        "_owner = AgentIdentity(persist=False)\n"
        "json.dump(_owner.delegate(action='read', target='crm', resource='customers/42', "
        "to=AgentIdentity(persist=False).did), open('grant.json', 'w'))"
    ),
    # The key file the MCP demo setup writes: an Ed25519 key named by its did:key.
    'Path("agent.key.json")': (
        "import base64, json\n"
        "from vouch.crypto import multikey\n"
        "from vouch.keys import generate_identity, keyfile\n"
        "_keys = generate_identity()\n"
        "_raw = base64.urlsafe_b64decode(json.loads(_keys.public_key_jwk)['x'] + '==')\n"
        "_did = 'did:key:' + multikey.encode_ed25519_public(_raw)\n"
        "keyfile.save('agent.key.json', keyfile.from_key_pair(_keys, did=_did))"
    ),
    # The page's file name stands for the one `vouch init --no-passphrase`
    # writes; a plain `vouch init` keeps the key's lock in the OS vault.
    '"~/.vouch/keyfiles/did-key-z6Mk....json"': (
        "import os\n"
        "from vouch.keys import generate_identity, keyfile\n"
        "_keys = generate_identity()\n"
        "os.makedirs(os.path.expanduser('~/.vouch/keyfiles'), mode=0o700, exist_ok=True)\n"
        "keyfile.save(os.path.expanduser('~/.vouch/keyfiles/did-key-z6Mk....json'), "
        "keyfile.from_key_pair(_keys, did=_keys.did))"
    ),
    'backend="local-file"': (
        "import json, os\nfrom vouch.keys import KeyManager, generate_identity\n"
        "os.environ['VOUCH_KEY_PASSPHRASE'] = 'correct horse battery staple'"
    ),
}

#: text only that sample holds -> the policy file its page shows, where
#: `vouch policy init` does not write the one it needs.
OWN_POLICY = {
    'Path("vouch-policy.json").read_text()': (
        '{"version": 1, "rules": [{"did": "did:web:agent.acme.example", '
        '"allow": [{"action": "submit_claim", "target": "*", "resource": "**"}]}]}'
    ),
}

#: text only that sample holds -> the arguments the page's commands pass it, where
#: "<did>" stands for the saved identity's DID.
ARGUMENTS = {"you = sys.argv[1]": ["<did>"]}

#: text only that sample holds -> the `vouch policy init` words its page gives,
#: where "<did>" stands for the saved identity's DID.
OWN_COMMANDS = {
    'guard = Guard("vouch-policy.json")  # the server, as it starts': (
        "--root <did> --target bank --action pay --resource accounts"
    ),
}

#: Values a page writes as a stand-in, and a real one to run the sample with.
_KEY = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
_MLDSA_KEY = multikey.encode_mldsa_public(bytes(1312))
STAND_INS = {
    "did:key:z6Mk...": f"did:key:{_KEY}",
    "z6Mk...": _KEY,
    '"u..."': repr(_MLDSA_KEY),
    # "Later, on a new device": a second key folder stands for it.
    "KeyManager().create_identity(recovered, password)": (
        "KeyManager('new-device').create_identity(recovered, password)"
    ),
}

#: The smallest picture an image sample can open.
_JPEG = bytes.fromhex(
    "ffd8ffe000104a46494600010100000100010000ffdb004300"
    + "08" * 64
    + "ffc0000b080001000101011100ffc40014000100000000000000000000000000000009"
    + "ffc40014100100000000000000000000000000000000ffda0008010100003f0037ffd9"
)

_ENTRY = re.compile(r"^\s*(?:slug|id): '([^']+)'", re.M)


@dataclass
class Sample:
    file: str
    line: int
    entry: str
    code: str

    def __str__(self) -> str:
        where = self.file if self.file.endswith(".md") else self.file.split("/")[-1]
        return f"{where}:{self.line}"


def _unescape(text: str) -> str:
    return re.sub(r"\\([`\\$'\"n])", lambda m: "\n" if m[1] == "n" else m[1], text)


def _in_file(name: str) -> List[Sample]:
    path = APP / name
    if not path.exists():
        return []
    raw = path.read_text(encoding="utf-8")
    found = []

    def add(start: int, code: str) -> None:
        entries = _ENTRY.findall(raw[:start])
        line = raw.count("\n", 0, start) + 1
        found.append(Sample(name, line, entries[-1] if entries else "", textwrap.dedent(code)))

    for match in re.finditer(r"^([ \t]*)\\`\\`\\`python\n(.*?)^[ \t]*\\`\\`\\`", raw, re.S | re.M):
        add(match.start(), _unescape(match[2]))
    for match in re.finditer(r"previewLanguage: '[Pp]ython',\s*preview: `((?:\\.|[^`\\])*)`", raw):
        add(match.start(), _unescape(match[1]))
    for match in re.finditer(r"language: '[Pp]ython',\s*code: `((?:\\.|[^`\\])*)`", raw):
        add(match.start(), _unescape(match[1]))
    for match in re.finditer(r"<pre><code>((?:(?!</code>).)*?)</code></pre>", raw, re.S):
        code = _unescape(match[1]).replace("&lt;", "<").replace("&gt;", ">")
        if re.search(r"^(import|from) vouch", code, re.M):
            add(match.start(), code)
    return found


def _in_knowledge(name: str) -> List[Sample]:
    path = REPO / name
    found = []
    for page in sorted(path.glob("*.md")) if path.is_dir() else [path]:
        raw = page.read_text(encoding="utf-8")
        for match in re.finditer(r"^```python\n(.*?)^```", raw, re.S | re.M):
            if any(marker in match[1] for marker in SIGNED_RECORDS):
                line = raw.count("\n", 0, match.start()) + 1
                file = page.relative_to(REPO).as_posix()
                found.append(Sample(file, line, page.stem, match[1]))
    return found


SAMPLES = [
    sample
    for name in FENCED + ["onboard/onboard-data.ts", "page.tsx", "blog/blog-data.ts"]
    for sample in _in_file(name)
] + [sample for name in KNOWLEDGE for sample in _in_knowledge(name)]


def _tree(code: str) -> ast.Module:
    try:
        return ast.parse(code)
    except SyntaxError:  # a step that uses `await` at the top
        return ast.parse("async def _sample():\n" + textwrap.indent(code, "    "))


def _program(code: str) -> str:
    try:
        compile(code, "sample", "exec")
        return code
    except SyntaxError:
        body = textwrap.indent(code, "    ")
        return f"import asyncio\n\n\nasync def _sample():\n{body}\n\nasyncio.run(_sample())\n"


def _missing_names(code: str) -> List[str]:
    """Names the sample reads and never makes, in the order setup.py can build them."""
    read: Set[str] = set()
    made: Set[str] = set(dir(builtins)) | {"__name__", "__file__"}
    for node in ast.walk(_tree(code)):
        if isinstance(node, ast.Name):
            (read if isinstance(node.ctx, ast.Load) else made).add(node.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            made.update((a.asname or a.name).split(".")[0] for a in node.names)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            made.add(node.name)
        elif isinstance(node, ast.arg):
            made.add(node.arg)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            made.add(node.name)
    return sorted(read - made)


def _with_setup(code: str) -> str:
    done: Set[str] = set()
    lines: List[str] = []

    def need(name: str) -> None:
        if name not in SETUP or name in done:
            return
        done.add(name)
        needs, build = SETUP[name]
        for other in needs:
            need(other)
        if build not in lines:
            lines.append(build)

    for name in _missing_names(code):
        need(name)
    return "\n".join(lines + [code])


def _run(sample: Sample, code: str, folder: Path, prepared: bool) -> subprocess.CompletedProcess:
    folder.mkdir()
    for written, real in STAND_INS.items():
        code = code.replace(written, real)
    code = code.replace("/var/lib/myapp", str(folder))
    (folder / "photo.jpg").write_bytes(_JPEG)
    env = {
        k: v for k, v in os.environ.items() if not (k.startswith("VOUCH_") and k != "VOUCH_VAULT")
    }
    env.update(
        HOME=str(folder),
        USERPROFILE=str(folder),
        PYTHONPATH=str(REPO),
        PYTHON_KEYRING_BACKEND="keyring.backends.null.Keyring",
    )
    did = "did:web:you.example.com"
    if prepared:  # the commands the guides have the reader run first
        cli = [sys.executable, "-m", "vouch.cli"]
        shim = folder / "bin"
        shim.mkdir()
        (shim / "vouch").write_text(f'#!/bin/sh\nexec "{sys.executable}" -m vouch.cli "$@"\n')
        (shim / "vouch").chmod(0o755)
        env["PATH"] = f"{shim}{os.pathsep}{env.get('PATH', '')}"

        def command(*words: str) -> str:
            return subprocess.run(
                cli + list(words),
                cwd=folder,
                env=env,
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=60,
                check=True,
            ).stdout.strip()

        command("init", "--yes")
        words = next(
            (w for marker, w in OWN_COMMANDS.items() if marker in sample.code),
            "--root yourcompany.com --target billing-api",
        )
        did = command("whoami")
        command("policy", "init", "vouch-policy.json", *words.replace("<did>", did).split())
        for marker, policy in OWN_POLICY.items():
            if marker in sample.code:
                (folder / "vouch-policy.json").write_text(policy)
    (folder / "sample.py").write_text(_program(code))
    arguments = next((a for marker, a in ARGUMENTS.items() if marker in sample.code), [])
    return subprocess.run(
        [sys.executable, "sample.py"] + [a.replace("<did>", did) for a in arguments],
        cwd=folder,
        env=env,
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        timeout=60,
    )


def _need(sample: Sample) -> Optional[str]:
    return next((why for marker, why in NEEDS.items() if marker in sample.code), None)


@pytest.mark.parametrize("sample", SAMPLES, ids=str)
def test_sample_runs(sample: Sample, tmp_path: Path) -> None:
    """It ends well, and no record in it is refused for a signature or a key
    that the sample left out."""
    for marker, fault in PENDING.items():
        if marker in sample.code:
            pytest.xfail(fault)
    why = _need(sample)
    if why:
        pytest.skip(f"needs {why}")
    earlier = [s for s in SAMPLES if s.file == sample.file and s.entry == sample.entry]
    earlier = [s for s in earlier if s.line < sample.line and not _need(s)]
    # As written first, then with what the page set up, then after the earlier steps.
    own = "".join(c + "\n" for marker, c in OWN_SETUP.items() if marker in sample.code)
    attempts = [(sample.code, False), (_with_setup(own + sample.code), True)]
    for count in range(1, len(earlier) + 1):
        joined = "\n".join([s.code for s in earlier[-count:]] + [sample.code])
        attempts.append((_with_setup(own + joined), True))
    failures: Dict[str, str] = {}
    for number, (code, prepared) in enumerate(attempts):
        try:
            result = _run(sample, code, tmp_path / str(number), prepared)
        except SyntaxError:
            continue
        if result.returncode == 0 and REFUSED not in result.stderr:
            return
        missing = re.search(
            r"No module named '(?!vouch['.])[\w.]+'|(?:needs|requires)[^\n]*: pip install"
            r"|needs the [\w-]+ package, which needs Python [\d.]+ or newer",
            result.stderr,
        )
        if missing:
            pytest.skip(f"an optional package is not installed: {missing[0]}")
        failures.setdefault("as written" if number == 0 else "with setup", result.stderr[-1500:])
    assert not failures, "\n".join(f"--- {how}\n{error}" for how, error in failures.items())


def _imported(tree: ast.Module) -> Dict[str, object]:
    """name -> the object, for what the sample imports from Vouch Protocol."""
    found: Dict[str, object] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] == "vouch":
                    module = importlib.import_module(alias.name)
                    top = alias.asname or "vouch"
                    found[top] = module if alias.asname else importlib.import_module("vouch")
        elif isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "vouch":
            module = importlib.import_module(node.module)
            for alias in node.names:
                try:
                    value = getattr(module, alias.name)
                except AttributeError:
                    value = importlib.import_module(f"{node.module}.{alias.name}")
                found[alias.asname or alias.name] = value
    return found


def _target(node: ast.expr, names: Dict[str, object]) -> Optional[object]:
    if isinstance(node, ast.Name):
        return names.get(node.id)
    if isinstance(node, ast.Attribute):
        owner = _target(node.value, names)
        if inspect.ismodule(owner) or inspect.isclass(owner):
            if not hasattr(owner, node.attr) and inspect.ismodule(owner):
                raise AssertionError(f"{owner.__name__} has no {node.attr}")
            return getattr(owner, node.attr, None)
    return None


@pytest.mark.parametrize("sample", SAMPLES, ids=str)
def test_imports_and_calls_match_the_code(sample: Sample) -> None:
    tree = _tree(sample.code)
    try:
        names = _imported(tree)
    except ModuleNotFoundError as error:
        # A framework the sample is written for may not be installed.
        if (error.name or "").split(".")[0] == "vouch":
            raise
        pytest.skip(f"an optional package is not installed: {error.name}")
    except ImportError as error:
        if "pip install" not in str(error):
            raise
        pytest.skip(str(error))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        function = _target(node.func, names)
        if function is None or not callable(function):
            continue
        try:
            signature = inspect.signature(function)
        except (TypeError, ValueError):
            continue
        if any(isinstance(a, ast.Starred) for a in node.args):
            continue
        keywords = {k.arg: None for k in node.keywords if k.arg}
        try:
            signature.bind_partial(*[None] * len(node.args), **keywords)
        except TypeError as error:
            raise AssertionError(f"{ast.unparse(node.func)}(...): {error}") from None
