"""
What a website sample that is not a whole program may assume.

A guide explains one step at a time, so a sample often uses names the page set
up earlier: the agent, the policy, the robot. Each name here is built the way
the guides build it. The test adds only the names a sample uses and does not
define itself, so a sample's own code is what runs.
"""

#: name -> (names it needs first, code that defines it)
SETUP = {}


def _add(names, code, needs=()):
    for name in names.split():
        SETUP[name] = (tuple(needs), code)


_add("vouch", "import vouch")
_add("os", "import os")
_add("Path", "from pathlib import Path")
_add("Call Guard", "from vouch.guard import Call, Guard")
_add("require", "from vouch.guard import require")
_add("Signer", "from vouch import Signer")
_add("AgentIdentity", "from vouch import AgentIdentity")
_add("generate_identity", "from vouch.keys import generate_identity")

_add(
    "agent agent_id",
    "from vouch import AgentIdentity\nagent = agent_id = AgentIdentity(persist=False)",
)
for _who in "owner helper worker principal sub_agent".split():
    _add(_who, f"from vouch import AgentIdentity\n{_who} = AgentIdentity(persist=False)")
_add("agent_did", "agent_did = agent.did", ["agent"])
_add("worker_did", "worker_did = worker.did", ["worker"])
_add("did", "did = agent.did", ["agent"])
_add("person", "from vouch import AgentIdentity\nperson = AgentIdentity(persist=False)")
_add(
    "guard",
    "from vouch.guard import Guard\nfrom vouch.policy import Policy\n"
    "guard = Guard(Policy.from_dict({'version': 1, 'target': 'billing-api', "
    "'trust': {'roots': [agent.did]}, 'rules': "
    "[{'did': '*', 'allow': [{'action': '*', 'target': '*', 'resource': '**'}]}]}))",
    ["agent"],
)
_add("policy", "policy = 'vouch-policy.json'")
_add(
    "grant",
    "grant = owner.delegate(action='read', target='crm', resource='customers/42', to=agent.did)",
    ["owner", "agent"],
)
_add("chain", "chain = [grant]", ["grant"])
_add(
    "credential",
    "credential = agent.sign(action='read', target='crm', resource='reports/q3')",
    ["agent"],
)
_add(
    "public_key",
    "public_key = agent.signer.get_public_key_multikey()",
    ["agent"],
)

# A key service that holds the private half: the sample passes its sign method.
_add(
    "sign",
    "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
    "from cryptography.hazmat.primitives import serialization\n"
    "_key = Ed25519PrivateKey.generate()\n"
    "sign = _key.sign\n"
    "public_key = _key.public_key().public_bytes("
    "serialization.Encoding.Raw, serialization.PublicFormat.Raw)",
)
_add("service", "class service:\n    sign = staticmethod(sign)", ["sign"])
_add(
    "private_key",
    "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
    "private_key = Ed25519PrivateKey.generate()",
)

# The framework pages bring their own tools and model.
for (
    _tool
) in "charge_invoice send_email search fetch_page charge refund read_day run_the_tool".split():
    _add(_tool, f"def {_tool}(*args, **kwargs):\n    '''A tool of yours.'''\n    return 'done'")
_add("charge_api", "def charge_api(*args):\n    return 'charged'")

# Robotics guides: the robot, its DID, and the key a verifier holds for it.
for _who, _domain in [
    ("robot", "robot"),
    ("authority", "authority"),
    ("assessor", "assessor"),
    ("planner", "planner"),
    ("operator", "operator"),
]:
    _add(
        _who,
        "from vouch.keys import generate_identity\nfrom vouch.signer import Signer\n"
        f"{_who} = Signer.from_keypair(generate_identity(domain='{_domain}.example.com'))",
    )
for _who in "robot authority assessor".split():
    _add(f"{_who}_key", f"{_who}_key = {{{_who}.did: {_who}.get_public_key_multikey()}}", [_who])
    # Robot credentials carry two proofs; a check needs the ML-DSA key too.
    _add(
        f"{_who}_mldsa",
        f"{_who}_mldsa = {{{_who}.did: {_who}.public_key_mldsa_multikey()}}",
        [_who],
    )
_add("robot_did", "robot_did = robot.did", ["robot"])
_add("authority_did", "authority_did = authority.did", ["authority"])
_add("peer_did", "peer_did = 'did:web:peer.example.com'")
_add(
    "scope_cred",
    "from vouch.profiles.robotics import build_physical_scope_credential\n"
    "scope_cred = build_physical_scope_credential(authority, subject_did=robot_did, "
    "max_force_n=80.0, max_speed_mps=2.0, max_speed_near_humans_mps=0.5, allowed_zones=['cell-3'])",
    ["authority", "robot_did"],
)
_add(
    "scope",
    "from vouch.profiles.robotics import verify_physical_scope_credential\n"
    "_ok, scope = verify_physical_scope_credential(scope_cred, "
    "{authority.did: authority.get_public_key_multikey()}, "
    "mldsa_keys={authority.did: authority.public_key_mldsa_multikey()})\n"
    "assert _ok",
    ["scope_cred"],
)
_add(
    "identity_cred",
    "from vouch.profiles.robotics import identity as _identity\n"
    "identity_cred = _identity.mint_robot_identity(robot, _identity.SoftwareRootOfTrust(kind='TPM'), "
    "make='Acme', model='AR-7', serial='SN-1')",
    ["robot"],
)
_add("config", "config = {'temperature': 0.0, 'max_torque': 12.5}")
_add(
    "att provenance_att",
    "from vouch.profiles.robotics import build_provenance_attestation as _build\n"
    "att = provenance_att = _build(robot, robot_did=robot_did, model_name='openvla-7b', "
    "weights_hash='u...', safety_policy='did:web:authority#policy-v3', config=config)",
    ["robot_did", "config"],
)
_add(
    "safety_rec",
    "from vouch.profiles.robotics import safety_record as _record\n"
    "safety_rec = _record.build_safety_record(assessor, robot_did=robot_did, "
    "summary=_record.SafetyEventLog().summarize())",
    ["assessor", "robot_did"],
)
_add(
    "credentials",
    "credentials = [identity_cred, provenance_att]",
    ["identity_cred", "provenance_att"],
)
_add(
    "status_list_cred",
    "from vouch.status.list import StatusList, build_status_list_credential\n"
    "status_list_cred = build_status_list_credential(issuer_did=authority.did, "
    "status_list=StatusList(status_list_id='https://fleet.example/status/1'))",
    ["authority"],
)

_add("boss", "boss = 'did:web:boss.example.com'")
_add(
    "action",
    "action = agent.sign(action='read', target='claim:HC-001', resource='claims/HC-001')",
    ["agent"],
)
for _name in "current_jwk next_jwk principal_priv_jwk agent_priv_jwk sub_agent_priv_jwk".split():
    _add(_name, f"{_name} = generate_identity().private_key_jwk", ["generate_identity"])
_add("password", "password = 'correct horse battery staple'")
_add("mcp", "from vouch.guard.mcp import FastMCP\nmcp = FastMCP('files')")
_add(
    "rules",
    "from vouch.policy import Rules\n"
    "rules = Rules(target='crm', roots=[boss]).allow('read_customer', resource='customers/**')",
    ["boss"],
)
_add("authority_state_key", "authority_key = authority.get_public_key_multikey()", ["authority"])
_add(
    "signed_state",
    "from vouch.status.authority import sign_authority_state\n"
    "signed_state = sign_authority_state(authority, 0, subject_did='did:web:worker.example.com')",
    ["authority"],
)
_add("signer", "from vouch import Signer\nsigner = agent.signer", ["agent"])
_add(
    "engine",
    "from vouch.profiles.reputation.engine import ReputationEngine\nengine = ReputationEngine()",
)
_add("os", "import os")
_add("RotatingKeyProvider", "from vouch.keys.kms import RotatingKeyProvider")
_add("BudgetVerifier", "from vouch.profiles.budgets import BudgetVerifier")
_add(
    "intent",
    "intent = {'action': 'read', 'target': 'claim:HC-001', 'resource': 'claims/HC-001'}",
)
_add("user_message", "user_message = 'Please read my claim.'")
_add("agent_pub", "agent_pub = agent.signer.get_public_key_multikey()", ["agent"])
_add("verify_reasoned_action", "from vouch.profiles.reasoning import verify_reasoned_action")
_add("lookup", "def lookup(ref):\n    return user_message.encode()", ["user_message"])
_add(
    "HeartbeatSession HeartbeatScheduler",
    "from vouch import HeartbeatScheduler, HeartbeatSession",
)
_add(
    "HeartbeatQuorum QuorumVitals",
    "from vouch.heartbeat.quorum import HeartbeatQuorum, QuorumVitals",
)
for _name in "senior junior".split():
    _add(
        _name,
        "from vouch import AgentIdentity, HeartbeatVitals\n"
        f"{_name} = HeartbeatVitals(vitals_did=AgentIdentity(persist=False).did)",
    )
_add("app", "from fastapi import FastAPI\napp = FastAPI()")
_add(
    "route_guard",
    "from vouch.guard.fastapi import RouteGuard\nroute_guard = RouteGuard()",
)
_add(
    "governor_signer",
    "from vouch.keys import generate_identity\nfrom vouch.signer import Signer\n"
    "governor_signer = Signer.from_keypair(generate_identity(domain='governor.example.com'))",
)
_add("tools vitals", "tools = vitals = []")
_add(
    "provider",
    "from opentelemetry.sdk.trace import TracerProvider\nprovider = TracerProvider()",
)
_add(
    "model",
    "from langchain_core.language_models.fake_chat_models import FakeListChatModel\n"
    "model = FakeListChatModel(responses=['done'])",
)
_add("sign_tools", "from vouch.integrations.langchain import sign_tools")
_add("request", "class request:\n    headers = {}")
_add(
    "crm_lookup",
    "def crm_lookup(customer_id: str) -> str:\n    return 'found ' + customer_id",
)
_add("send_email", "def send_email(to: str, body: str) -> str:\n    return 'sent'")
_add("show_and_ask", "def show_and_ask(screen):\n    return True")
_add(
    "card",
    "card = owner.job_card('Look up 20 customers and email Asha', to=agent.did, "
    "tools=[crm_lookup, send_email], target='acme-dev', approve=lambda screen, body: True)",
    ["owner", "agent", "crm_lookup", "send_email"],
)
