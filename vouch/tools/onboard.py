"""
Vouch Protocol Onboarding Wizard.

Implements the six-step adoption path from the Vouch Protocol paper, section
12.2, as an interactive CLI wizard. See ``docs/onboarding-wizard-spec.md`` for
the design contract that both this module and the website's /onboard stepper
satisfy.

Public entrypoint is :func:`run_wizard`, called from ``vouch.cli.cmd_onboard``.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from vouch.crypto import multikey
from vouch.keys import (
    MLDSA,
    MLDSA44,
    IdentityExistsError,
    KeyManager,
    generate_identity,
    passphrase_from_env,
)

# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------

STATE_PATH = Path.home() / ".vouch" / "onboarding.json"

STEP_SLUGS = ["identity", "tier", "policy", "toolwire", "verifier", "heartbeat"]

TIER_CHOICES = ["edge", "standard", "regulated"]
LANG_CHOICES = ["python", "typescript", "go"]

ACTION_PRESETS: Dict[str, List[Dict[str, Any]]] = {
    "read-only": [
        {"name": "search.web", "description": "Read-only web search", "scope": "https://*"},
        {"name": "read.file", "description": "Read a local file", "scope": "fs:read:./**"},
    ],
    "read-write-scoped": [
        {"name": "search.web", "description": "Read-only web search", "scope": "https://*"},
        {"name": "read.file", "description": "Read a local file", "scope": "fs:read:./**"},
        {
            "name": "write.file",
            "description": "Write to an allow-listed directory",
            "scope": "fs:write:./out/**",
            "requires": {"max_delegation_depth": 1},
        },
        {
            "name": "http.post",
            "description": "POST to a known partner API",
            "scope": "https://api.partner.example/**",
            "requires": {"max_delegation_depth": 0},
        },
    ],
    "regulated": [
        {
            "name": "kyc.lookup",
            "description": "Look up a verified customer record",
            "scope": "kyc:read:customers",
            "requires": {"max_delegation_depth": 0, "audit": "required"},
        },
        {
            "name": "ledger.read",
            "description": "Read ledger balance",
            "scope": "ledger:read:accounts/*",
            "requires": {"max_delegation_depth": 0, "audit": "required"},
        },
        {
            "name": "ledger.transfer",
            "description": "Initiate a transfer (heartbeat-gated)",
            "scope": "ledger:write:transfers",
            "requires": {
                "max_delegation_depth": 0,
                "audit": "required",
                "heartbeat_quorum": 3,
            },
        },
    ],
}


@dataclass
class StepRecord:
    status: str = "pending"  # pending | done | skipped
    completed_at: Optional[str] = None
    note: Optional[str] = None


@dataclass
class OnboardState:
    version: int = 1
    started_at: str = field(default_factory=lambda: _now_iso())
    completed_at: Optional[str] = None
    domain: Optional[str] = None
    did: Optional[str] = None
    public_key_jwk: Optional[str] = None
    tier: Optional[str] = None
    policy_path: Optional[str] = None
    action_preset: Optional[str] = None
    toolwire_lang: Optional[str] = None
    verifier_lang: Optional[str] = None
    heartbeat_quorum: int = 1
    out_dir: str = "."
    # On by default (--no-post-quantum turns it off): list the post-quantum key
    # in did.json and sign with both proofs (signing.hybrid in the policy).
    post_quantum: bool = True
    # True when did.json lists the post-quantum key (#key-2), so the sidecar
    # signs with both proofs (signing.hybrid in vouch-policy.json).
    hybrid: bool = False
    # The ML-DSA public key (a Multikey) did.json lists as #key-2, when it
    # lists one. The generated verifier checks the post-quantum proof with it.
    post_quantum_public_key: Optional[str] = None
    steps: Dict[str, StepRecord] = field(
        default_factory=lambda: {s: StepRecord() for s in STEP_SLUGS}
    )

    def to_json(self) -> Dict[str, Any]:
        d = dataclasses.asdict(self)
        d["steps"] = {k: dataclasses.asdict(v) for k, v in self.steps.items()}
        return d

    @classmethod
    def from_json(cls, raw: Dict[str, Any]) -> "OnboardState":
        steps_raw = raw.pop("steps", {}) or {}
        steps = {s: StepRecord(**(steps_raw.get(s) or {})) for s in STEP_SLUGS}
        st = cls(**{k: v for k, v in raw.items() if k in {f.name for f in dataclasses.fields(cls)}})
        st.steps = steps
        return st


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def load_state() -> Optional[OnboardState]:
    if not STATE_PATH.exists():
        return None
    try:
        with open(STATE_PATH, "r") as f:
            return OnboardState.from_json(json.load(f))
    except (OSError, json.JSONDecodeError, TypeError):
        return None


def save_state(state: OnboardState) -> None:
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = STATE_PATH.with_suffix(".json.tmp")
    with open(tmp, "w") as f:
        json.dump(state.to_json(), f, indent=2)
    os.replace(tmp, STATE_PATH)


def reset_state() -> bool:
    if STATE_PATH.exists():
        STATE_PATH.unlink()
        return True
    return False


# ---------------------------------------------------------------------------
# I/O abstraction (so the website preview can drive the same engine)
# ---------------------------------------------------------------------------


@dataclass
class WizardIO:
    """Abstracts prompts and output so non-interactive and dry-run modes can
    drive the engine without a terminal."""

    interactive: bool = True
    dry_run: bool = False
    answers: Dict[str, str] = field(default_factory=dict)
    written: Dict[str, str] = field(default_factory=dict)
    out: Callable[[str], None] = print
    #: Save a new key with no lock at all (--no-passphrase).
    no_passphrase: bool = False
    #: The command that was run, for a refusal to print with a flag added.
    argv: List[str] = field(default_factory=lambda: ["onboard"])

    def ask(
        self,
        key: str,
        prompt: str,
        default: Optional[str] = None,
        choices: Optional[List[str]] = None,
    ) -> str:
        if key in self.answers:
            return self.answers[key]
        if not self.interactive:
            if default is not None:
                return default
            raise ValueError(
                f"Non-interactive run missing required input: {key}. Pass it as a CLI flag."
            )
        suffix = f" [{default}]" if default else ""
        if choices:
            suffix = f" ({'/'.join(choices)}){suffix}"
        while True:
            raw = input(f"{prompt}{suffix}: ").strip()
            if not raw and default is not None:
                return default
            if choices and raw not in choices:
                print(f"  Please choose one of: {', '.join(choices)}")
                continue
            if raw:
                return raw

    def write(self, path: str, content: str) -> None:
        """Write content to ``path`` (relative to out_dir resolution at call
        site), or stash it in :attr:`written` under dry-run."""
        if self.dry_run:
            self.written[path] = content
            self.out(f"  [dry-run] would write {path} ({len(content)} bytes)")
            return
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
        self.out(f"  wrote {path}")


# ---------------------------------------------------------------------------
# Banner and helpers
# ---------------------------------------------------------------------------


BANNER = """
╔══════════════════════════════════════════════════════════════════╗
║  Vouch Protocol Onboarding Wizard                                ║
║  Adoption path: identity to heartbeat in six steps               ║
╚══════════════════════════════════════════════════════════════════╝
"""


def _step_header(num: int, title: str, io: WizardIO) -> None:
    io.out("")
    io.out(f"─── Step {num} of 6: {title} ───")


# A host name, with an optional port written the did:web way (":" as "%3A").
_DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(%3a[0-9]{1,5})?$")


def _did_from_domain(domain: str) -> str:
    """Build the did:web identifier for a host name.

    Raises:
      ValueError: the value is not a plain host name. The DID is written into
        the generated starter files, so anything else is refused here.
    """
    host = domain.strip().lower()
    if not _DOMAIN_RE.match(host) or ".." in host:
        raise ValueError(
            f"{domain!r} is not a domain name. Use a host such as agent.example.com, "
            "with no scheme, path, or spaces."
        )
    return f"did:web:{host}"


def _render(template: str, values: Dict[str, str]) -> str:
    """Fill the ``@@NAME@@`` placeholders of a starter-file template.

    The template is filled in one pass, so a value is never scanned for
    placeholders itself.
    """

    def fill(match: "re.Match[str]") -> str:
        name = match.group(1)
        if name not in values:
            raise ValueError(f"starter template has an unknown placeholder: {match.group(0)}")
        return values[name]

    return re.sub(r"@@([A-Z_]+)@@", fill, template)


def _starter_values(state: OnboardState) -> Dict[str, str]:
    """Values written into the generated tool wrapper and verifier.

    Everything that lands inside code is emitted as a quoted string literal.
    """
    did = state.did or "did:web:agent.acme.example"
    public_key_jwk = state.public_key_jwk
    if not public_key_jwk and state.did:
        public_key_jwk = KeyManager().get_public_key(state.did)
    if not public_key_jwk:
        raise ValueError(
            f"No public key found for {did}. Re-run with --reset to create the identity again."
        )
    jwk_dict = json.loads(public_key_jwk)
    raw_public = base64.urlsafe_b64decode(jwk_dict["x"] + "=" * (-len(jwk_dict["x"]) % 4))
    public_jwk = {"kty": jwk_dict["kty"], "crv": jwk_dict["crv"], "x": jwk_dict["x"]}
    return {
        "DID": did,
        "SIDECAR_COMMAND": _sidecar_command(state, policy="vouch-policy.json"),
        "DID_LITERAL": json.dumps(did),
        "POLICY_LITERAL": json.dumps(state.policy_path or "./vouch-policy.json"),
        "PUBLIC_KEY_JWK_LITERAL": repr(json.dumps(public_jwk, separators=(",", ":"))),
        "PUBLIC_KEY_JWK_OBJECT": json.dumps(public_jwk),
        "PUBLIC_KEY_MULTIKEY_LITERAL": json.dumps(multikey.encode_ed25519_public(raw_public)),
    }


def _verifier_post_quantum_key(state: OnboardState) -> Optional[str]:
    """The ML-DSA-44 key the generated verifier checks the post-quantum proof
    with: the one did.json lists, when the sidecar signs with both proofs.

    Raises:
      ValueError: the sidecar signs with both proofs but the key is not known
        (the identity is locked and VOUCH_KEY_PASSPHRASE is not set).
    """
    if not state.hybrid:
        return None
    key = state.post_quantum_public_key
    if not key and state.did:
        key = _saved_post_quantum_public_key(KeyManager(), state.did)
    if not key:
        raise ValueError(
            f"The post-quantum key of {state.did} could not be read. Set "
            "VOUCH_KEY_PASSPHRASE and run `vouch onboard --resume` again."
        )
    return key


# The gate in the generated Python verifier for an Ed25519-only issuer: its
# credentials carry the Ed25519 proof alone, so the verifier opts out of the
# post-quantum proof it requires by default.
_PY_GATE_CALL = (
    "vouch.verify(\n"
    "        token,\n"
    "        public_key=ISSUER_PUBLIC_KEY,\n"
    "        allow_did_resolution=False,\n"
    "        require_post_quantum=False,\n"
    "    )"
)


def _split_literal(value: str, indent: str, width: int = 64) -> str:
    """A long string as a run of quoted pieces, one per line."""
    pieces = [value[i : i + width] for i in range(0, len(value), width)] or [""]
    return f"\n{indent}".join(json.dumps(piece) for piece in pieces)


def _verifier_post_quantum_values(lang: str, key: Optional[str]) -> Dict[str, str]:
    """The lines a generated verifier gets when the sidecar signs with both
    proofs: the issuer's ML-DSA-44 public key, and the option that makes the
    verifier check the post-quantum proof with it. Empty otherwise."""
    if lang == "python":
        if not key:
            return {
                "PQ_KEY_LINES": "",
                "GATE_CALL": _PY_GATE_CALL,
            }
        return {
            "PQ_KEY_LINES": (
                "# The issuer's post-quantum (ML-DSA-44) public key, #key-2 in did.json.\n"
                "# Credentials must carry both proofs, and this key checks the second one.\n"
                "ISSUER_MLDSA_KEY = (\n"
                f"    {_split_literal(key, '    ')}\n"
                ")\n"
            ),
            "GATE_CALL": (
                "vouch.verify(\n"
                "        token,\n"
                "        public_key=ISSUER_PUBLIC_KEY,\n"
                "        mldsa_public_key=ISSUER_MLDSA_KEY,\n"
                "        allow_did_resolution=False,\n"
                "    )"
            ),
        }
    if lang == "typescript":
        if not key:
            # The issuer signs with Ed25519 alone: accept that, on purpose.
            return {"PQ_KEY_LINES": "", "PQ_VERIFY_ARG": ", { requirePostQuantum: false }"}
        return {
            "PQ_KEY_LINES": (
                "// The issuer's post-quantum (ML-DSA-44) public key, #key-2 in did.json.\n"
                "// Credentials must carry both proofs, and this key checks the second one.\n"
                "const ISSUER_MLDSA_KEY =\n"
                f"  {_split_literal(key, '  ').replace(chr(10), ' +' + chr(10))};\n"
            ),
            "PQ_VERIFY_ARG": ", { mldsaPublicKey: ISSUER_MLDSA_KEY }",
        }
    if not key:
        return {
            "PQ_GO_GET": "",
            "PQ_IMPORT": "",
            "PQ_KEY_CONST": "",
            "PQ_KEY_LOAD": "",
            # The issuer signs with Ed25519 alone: accept that, on purpose.
            "PQ_VERIFY_OPTION": "\n\t\t\tsigner.WithRequirePostQuantum(false),",
        }
    return {
        "PQ_GO_GET": "",
        "PQ_IMPORT": "",
        "PQ_KEY_CONST": (
            "\n\t// The issuer's post-quantum (ML-DSA) public key, #key-2 in did.json.\n"
            "\t// Credentials must carry both proofs, and this key checks the second one.\n"
            "\tIssuerMLDSAKey = "
            f"{_split_literal(key, chr(9) + chr(9)).replace(chr(10), ' +' + chr(10))}"
        ),
        "PQ_KEY_LOAD": (
            "\t_, mlRaw, err := signer.MultikeyDecode(IssuerMLDSAKey)\n"
            "\tif err != nil {\n"
            '\t\treturn nil, fmt.Errorf("issuer ML-DSA key: %w", err)\n'
            "\t}\n"
            "\tissuerMLDSA, err := signer.ParseMLDSAPublicKey(mlRaw)\n"
            "\tif err != nil {\n"
            '\t\treturn nil, fmt.Errorf("issuer ML-DSA key: %w", err)\n'
            "\t}\n"
        ),
        "PQ_VERIFY_OPTION": "\n\t\t\tsigner.WithMLDSAPublicKey(issuerMLDSA),",
    }


def _ed25519_did_document(did: str, public_key_jwk: str) -> Dict[str, Any]:
    pk = json.loads(public_key_jwk)
    return {
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/suites/jws-2020/v1",
        ],
        "id": did,
        "verificationMethod": [
            {
                "id": f"{did}#key-1",
                "type": "JsonWebKey2020",
                "controller": did,
                "publicKeyJwk": {
                    "kty": pk.get("kty"),
                    "crv": pk.get("crv"),
                    "x": pk.get("x"),
                },
            }
        ],
        "authentication": [f"{did}#key-1"],
        "assertionMethod": [f"{did}#key-1"],
    }


def build_did_document(
    did: str,
    public_key_jwk: str,
    post_quantum_key: Optional[str] = None,
    slhdsa128_key: Optional[str] = None,
) -> Dict[str, Any]:
    """The DID document to host for a did:web identity.

    It lists the Ed25519 key as ``#key-1`` and, when given, the ML-DSA-44 key
    (a Multikey) as ``#key-2`` and the SLH-DSA-SHA2-128s key (a Multikey) as
    ``#key-3``, the slots the identity file keeps them in. The wizard writes
    this as did.json, and ``vouch did-document`` prints it.
    """
    did_doc = _ed25519_did_document(did, public_key_jwk)
    if post_quantum_key:
        # The post-quantum key sits in the "#key-2" slot beside the Ed25519 key.
        method = f"{did}#key-2"
        did_doc["verificationMethod"].append(
            {
                "id": method,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": post_quantum_key,
            }
        )
        did_doc["assertionMethod"].append(method)
        did_doc["@context"].append("https://w3id.org/security/multikey/v1")
    if slhdsa128_key:
        # The SLH-DSA key sits in the "#key-3" slot.
        method = f"{did}#key-3"
        did_doc["verificationMethod"].append(
            {
                "id": method,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": slhdsa128_key,
            }
        )
        did_doc["assertionMethod"].append(method)
        if "https://w3id.org/security/multikey/v1" not in did_doc["@context"]:
            did_doc["@context"].append("https://w3id.org/security/multikey/v1")
    return did_doc


# ---------------------------------------------------------------------------
# Step implementations
# ---------------------------------------------------------------------------


def _saved_post_quantum_public_key(km: KeyManager, did: str) -> Optional[str]:
    """The identity's saved ML-DSA-44 public key (a Multikey), or None when the
    identity has none, or is locked and VOUCH_KEY_PASSPHRASE is not set.

    Raises:
      IdentityDamagedError: the identity file is damaged.
    """
    try:
        # A passphrase in the environment is for a locked identity only.
        passphrase = passphrase_from_env() if km.is_locked(did) else None
        return km.post_quantum_public_key(did, passphrase or None)
    except FileNotFoundError:
        return None


def _create_locked(km: KeyManager, kp: Any, io: WizardIO) -> None:
    """Save the new identity the way `vouch init` locks one: none at all
    with --no-passphrase; else a random lock kept in the OS vault; else
    VOUCH_KEY_PASSPHRASE; else, at a terminal, a passphrase typed twice.
    A run with no terminal and none of these saves nothing, and the error
    names the exact command and variable that save it."""
    from vouch.keys import ask_new_passphrase
    from vouch.keys.vault import NoVaultError, no_vault_refusal, rerun_command

    rerun = rerun_command(io.argv)
    try:
        km.create_identity(kp, password=None, plain=io.no_passphrase)
        return
    except NoVaultError as e:
        if not (io.interactive and sys.stdin.isatty()):
            raise ValueError(no_vault_refusal(rerun, e.reason)) from None
        said = f" that it can use ({e.reason})" if e.reason else ""
    io.out(
        f"  This computer has no OS vault to keep the key's lock in{said}, so it is locked with a "
        "passphrase. You will need it each time the key signs (set VOUCH_KEY_PASSPHRASE)."
    )
    answered, passphrase = ask_new_passphrase(kp.did, sys.stdout)
    if not answered:
        raise ValueError("no identity was saved")
    if not passphrase:
        raise ValueError(
            f"no passphrase was given, so nothing was saved. To save it with no lock at all, "
            f"run `{rerun}`"
        )
    km.create_identity(kp, password=passphrase)


def step_identity(state: OnboardState, io: WizardIO) -> None:
    _step_header(1, "Identity (generate issuer DID)", io)
    domain = io.ask(
        "domain",
        "Domain that will host the DID Document (e.g. agent.acme.example)",
        default=state.domain,
    )
    state.did = _did_from_domain(domain)
    state.domain = state.did[len("did:web:") :]

    # An identity that already exists for this DID is kept. Generating a new
    # one would replace its private key and orphan a published did.json.
    km = KeyManager()
    existing_key = km.get_public_key(state.did)
    new_post_quantum_key: Optional[str] = None
    created = False
    if not existing_key and os.path.exists(km._get_filename(state.did)):
        raise ValueError(
            f"{km._get_filename(state.did)} already holds a different or damaged identity, "
            "so it was left as it is. Move it aside to create a new one."
        )
    if existing_key:
        state.public_key_jwk = existing_key
        io.out("  Using the identity already in your keystore for this domain")
    else:
        kp = generate_identity(state.domain, post_quantum=True)
        pq_row = kp.key_for(MLDSA)
        new_post_quantum_key = pq_row.public_key if pq_row else None
        state.public_key_jwk = kp.public_key_jwk
        if not io.dry_run:
            try:
                _create_locked(km, kp, io)
                created = True
            except IdentityExistsError:
                # Another program created it a moment ago. Use that one, if it
                # really is this identity.
                existing = km.get_public_key(state.did)
                if existing is None:
                    raise ValueError(
                        f"{km._get_filename(state.did)} holds a different identity, so it was "
                        "left as it is."
                    ) from None
                state.public_key_jwk = existing
                new_post_quantum_key = None
                io.out("  Using the identity already in your keystore for this domain")

    # The post-quantum key (#key-2) is listed by default (--no-post-quantum
    # leaves it out): a DID document that lists it makes verifiers require a
    # post-quantum proof on everything the DID signs, so the sidecar signs
    # with both proofs (signing.hybrid). The same rule as `vouch did-document`.
    # Reading the saved key also checks the whole identity file, so a damaged
    # identity is reported here either way.
    saved_post_quantum_key = (
        new_post_quantum_key
        if io.dry_run and new_post_quantum_key
        else _saved_post_quantum_public_key(km, state.did)
    )
    post_quantum_key: Optional[str] = None
    if state.post_quantum:
        post_quantum_key = saved_post_quantum_key
        if not post_quantum_key and any(
            e["did"] == state.did and e.get("encrypted") for e in km.list_identities()
        ):
            io.out(
                "  The post-quantum key (#key-2) is left out: the identity is locked. Set "
                "VOUCH_KEY_PASSPHRASE and run the wizard again to list it"
            )
        elif not post_quantum_key:
            io.out(
                "  The post-quantum key (#key-2) is left out: the identity has none. Add it "
                f"with `vouch init --did {state.did} --add-post-quantum-key` and run the "
                "wizard again"
            )
    state.hybrid = bool(post_quantum_key)
    state.post_quantum_public_key = post_quantum_key
    did_doc = build_did_document(state.did, state.public_key_jwk, post_quantum_key)
    out_path = str(Path(state.out_dir) / "did.json")
    io.write(out_path, json.dumps(did_doc, indent=2))

    io.out(f"  DID:        {state.did}")
    io.out(f"  Publish at: https://{state.domain}/.well-known/did.json")
    if state.hybrid:
        io.out(
            "  did.json lists the post-quantum key (#key-2), so verifiers require a "
            "post-quantum proof: the sidecar signs with both proofs (signing.hybrid)"
        )
    if created:
        io.out(
            "  Private key stored at ~/.vouch/keys/ without a passphrase. To lock it with one, "
            "create the identity with `vouch init` before running the wizard"
        )


def step_tier(state: OnboardState, io: WizardIO) -> None:
    _step_header(2, "Sidecar tier", io)
    io.out("  edge       - in-process signer, lowest latency, single tenant")
    io.out("  standard   - colocated sidecar, KMS-backed, multi-agent")
    io.out("  regulated  - separate VPC, HSM-backed, mandatory heartbeat quorum")
    tier = io.ask("tier", "Tier", default=state.tier or "standard", choices=TIER_CHOICES)
    state.tier = tier
    if tier == "regulated":
        state.heartbeat_quorum = 3
        io.out("  Regulated tier: heartbeat quorum set to 3 (mandatory)")


def policy_document(did: str, preset: str, hybrid: bool = False) -> Dict[str, Any]:
    """The vouch-policy.json the wizard writes: ``did`` is trusted, and the
    rules let it sign (and the API accept) the preset's actions, on any
    target and resource, as the earlier allow-list did."""
    allow = [
        {"id": action["name"], "action": action["name"], "target": "*", "resource": "**"}
        for action in ACTION_PRESETS[preset]
    ]
    document: Dict[str, Any] = {
        "version": 1,
        "description": (
            f"Written by vouch onboard ({preset} preset): the actions {did} may sign and "
            "your API accepts. Narrow target and resource for each action before production."
        ),
        "trust": {"issuers": [did]},
        "rules": [{"did": did, "allow": allow}],
    }
    # signing.hybrid is on by default; a DID document without the ML-DSA
    # key needs it off, or the sidecar would sign a proof nobody can check.
    document["signing"] = {"hybrid": bool(hybrid)}
    return document


def step_policy(state: OnboardState, io: WizardIO) -> None:
    _step_header(3, "Policy (the actions your agent may sign)", io)
    io.out("  Presets:")
    for name, actions in ACTION_PRESETS.items():
        io.out(f"    {name:<20} {len(actions)} actions")
    preset = io.ask(
        "action_preset",
        "Starter preset",
        default=state.action_preset
        or ("regulated" if state.tier == "regulated" else "read-write-scoped"),
        choices=list(ACTION_PRESETS.keys()),
    )
    state.action_preset = preset
    doc = policy_document(state.did or "did:web:agent.acme.example", preset, state.hybrid)
    out_path = str(Path(state.out_dir) / "vouch-policy.json")
    state.policy_path = out_path
    io.write(out_path, json.dumps(doc, indent=2))
    if os.name != "nt":
        try:
            # The sidecar refuses a policy file other accounts can change.
            os.chmod(out_path, 0o644)
        except OSError:
            pass
    io.out(f"  {len(ACTION_PRESETS[preset])} actions allowed for {state.did} in vouch-policy.json")
    if state.hybrid:
        io.out("  signing.hybrid is on: the sidecar signs with both proofs")


def step_toolwire(state: OnboardState, io: WizardIO) -> None:
    _step_header(4, "Wire tool calls to /sign", io)
    lang = io.ask(
        "toolwire_lang", "Language", default=state.toolwire_lang or "python", choices=LANG_CHOICES
    )
    state.toolwire_lang = lang
    snippet = _render(_TOOLWIRE_SNIPPETS[lang], _starter_values(state))
    ext = {"python": "py", "typescript": "ts", "go": "go"}[lang]
    out_path = str(Path(state.out_dir) / f"vouch-toolwire.{ext}")
    io.write(out_path, snippet)


def step_verifier(state: OnboardState, io: WizardIO) -> None:
    _step_header(5, "Verifier at the API boundary", io)
    lang = io.ask(
        "verifier_lang",
        "Language",
        default=state.verifier_lang or state.toolwire_lang or "python",
        choices=LANG_CHOICES,
    )
    state.verifier_lang = lang
    values = _starter_values(state)
    values.update(_verifier_post_quantum_values(lang, _verifier_post_quantum_key(state)))
    snippet = _render(_VERIFIER_SNIPPETS[lang], values)
    ext = {"python": "py", "typescript": "ts", "go": "go"}[lang]
    out_path = str(Path(state.out_dir) / f"vouch-verifier.{ext}")
    io.write(out_path, snippet)


def step_heartbeat(state: OnboardState, io: WizardIO) -> None:
    _step_header(6, "Heartbeat vitals service (long-running agents)", io)
    if state.tier != "regulated":
        deploy = io.ask(
            "heartbeat_deploy",
            "Deploy a heartbeat vitals service? (recommended for any agent running > 5 min)",
            default="yes",
            choices=["yes", "no"],
        )
        if deploy == "no":
            state.steps["heartbeat"] = StepRecord(
                status="skipped", completed_at=_now_iso(), note="user declined"
            )
            io.out("  Skipped. You can re-run `vouch onboard --resume` later to add this.")
            return
    quorum = state.heartbeat_quorum if state.tier == "regulated" else 1
    state.heartbeat_quorum = quorum
    manifest = _heartbeat_manifest(state.did or "did:web:agent.acme.example", quorum)
    out_path = str(Path(state.out_dir) / "vouch-heartbeat.yaml")
    io.write(out_path, manifest)
    io.out(f"  Quorum: {quorum} vitals service{'s' if quorum != 1 else ''}")


STEPS: List[Callable[[OnboardState, WizardIO], None]] = [
    step_identity,
    step_tier,
    step_policy,
    step_toolwire,
    step_verifier,
    step_heartbeat,
]


# ---------------------------------------------------------------------------
# Snippets (kept short; production users will adapt these)
# ---------------------------------------------------------------------------


_TOOLWIRE_SNIPPETS = {
    "python": '''"""Vouch Protocol tool-call wrapper.

Wrap a tool so that every call first asks the sidecar to sign what the agent is
about to do. The sidecar holds the signing key. This process never sees it.

Start the sidecar before the agent:

    @@SIDECAR_COMMAND@@
"""
import json
from typing import Any, Callable, Dict, Optional

import httpx

SIDECAR_URL = "http://127.0.0.1:8877/sign"
ISSUER_DID = @@DID_LITERAL@@


def vouch_headers(
    action: str, target: str, resource: str, valid_seconds: Optional[int] = None
) -> Dict[str, str]:
    """Ask the sidecar to sign one action and return the header to send with it.

    `valid_seconds` is how long the signature stays valid. Leave it out to get
    the sidecar's default.
    """
    request: Dict[str, Any] = {
        "intent": {"action": action, "target": target, "resource": resource}
    }
    if valid_seconds is not None:
        request["validSeconds"] = valid_seconds
    # Straight to the sidecar: trust_env=False uses no proxy from the environment.
    response = httpx.post(SIDECAR_URL, json=request, timeout=2.0, trust_env=False)
    response.raise_for_status()
    credential = response.json()
    if credential.get("issuer") != ISSUER_DID:
        raise RuntimeError("the sidecar signed as an unexpected issuer")
    return {"Vouch-Credential": json.dumps(credential, separators=(",", ":"))}


def vouch_tool(
    action: str, target: str, resource: str, valid_seconds: Optional[int] = None
) -> Callable:
    """Decorator: sign the action, then call the tool with `_vouch_headers` set."""

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            kwargs["_vouch_headers"] = vouch_headers(action, target, resource, valid_seconds)
            return fn(*args, **kwargs)

        return wrapped

    return decorator


# Example. This signature is good for two minutes:
# @vouch_tool(
#     "http.post",
#     target="partner-api",
#     resource="https://api.partner.example/orders",
#     valid_seconds=120,
# )
# def send_to_partner(body: dict, _vouch_headers=None):
#     return httpx.post("https://api.partner.example/orders", json=body, headers=_vouch_headers)
''',
    "typescript": """/**
 * Vouch Protocol tool-call wrapper.
 *
 * Wrap a tool so that every call first asks the sidecar to sign what the agent
 * is about to do. The sidecar holds the signing key. This process never sees it.
 *
 * Start the sidecar before the agent:
 *
 *   @@SIDECAR_COMMAND@@
 */
const SIDECAR_URL = "http://127.0.0.1:8877/sign";
const ISSUER_DID = @@DID_LITERAL@@;

export interface Intent {
  action: string;
  target: string;
  resource: string;
}

export type VouchHeaders = Record<string, string>;

/**
 * Ask the sidecar to sign one action and return the header to send with it.
 * `validSeconds` is how long the signature stays valid. Leave it out to get the
 * sidecar's default.
 */
export async function vouchHeaders(intent: Intent, validSeconds?: number): Promise<VouchHeaders> {
  const res = await fetch(SIDECAR_URL, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(validSeconds === undefined ? { intent } : { intent, validSeconds }),
    redirect: "error", // only the sidecar itself answers
  });
  if (!res.ok) throw new Error(`Vouch Protocol sidecar /sign failed: ${res.status}`);
  const credential = await res.json();
  if (credential.issuer !== ISSUER_DID) {
    throw new Error("the sidecar signed as an unexpected issuer");
  }
  // Header values must be ASCII, so escape anything else.
  const token = JSON.stringify(credential).replace(
    /[\\u007f-\\uffff]/g,
    (c) => "\\\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
  return { "Vouch-Credential": token };
}

/** Wrap a tool so each call is signed first. The tool gets the headers as its last argument. */
export function vouchTool<A extends unknown[], R>(
  intent: Intent,
  fn: (...args: [...A, VouchHeaders]) => R | Promise<R>,
  validSeconds?: number,
): (...args: A) => Promise<R> {
  return async (...args: A) => fn(...args, await vouchHeaders(intent, validSeconds));
}

// Example:
// const sendToPartner = vouchTool(
//   { action: "http.post", target: "partner-api", resource: "https://api.partner.example/orders" },
//   (body: unknown, headers: VouchHeaders) =>
//     fetch("https://api.partner.example/orders", {
//       method: "POST",
//       headers: { ...headers, "content-type": "application/json" },
//       body: JSON.stringify(body),
//     }),
// );
""",
    "go": """// Vouch Protocol tool-call wrapper.
//
// Call VouchSign before a tool runs to ask the sidecar to sign what the agent
// is about to do. The sidecar holds the signing key. This process never sees it.
//
// Start the sidecar before the agent:
//
//	@@SIDECAR_COMMAND@@
package vouchwire

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	SidecarURL = "http://127.0.0.1:8877/sign"
	IssuerDID  = @@DID_LITERAL@@
)

// Intent is the action the agent is about to take.
type Intent struct {
	Action   string `json:"action"`
	Target   string `json:"target"`
	Resource string `json:"resource"`
}

// client goes straight to the sidecar: no proxy, and no redirect is followed.
var client = &http.Client{
	Timeout:   2 * time.Second,
	Transport: &http.Transport{},
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

type signRequest struct {
	Intent       Intent `json:"intent"`
	ValidSeconds int    `json:"validSeconds,omitempty"`
}

// VouchSign asks the sidecar to sign intent. Send the returned string as the
// Vouch-Credential header of the call the tool makes.
//
// validFor is how long the signature stays valid. Pass 0 to get the sidecar's
// default.
func VouchSign(intent Intent, validFor time.Duration) (string, error) {
	body, err := json.Marshal(signRequest{Intent: intent, ValidSeconds: int(validFor / time.Second)})
	if err != nil {
		return "", err
	}
	resp, err := client.Post(SidecarURL, "application/json", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("vouch sidecar /sign: %s: %s", resp.Status, strings.TrimSpace(string(raw)))
	}
	var credential struct {
		Issuer string `json:"issuer"`
	}
	if err := json.Unmarshal(raw, &credential); err != nil {
		return "", err
	}
	if credential.Issuer != IssuerDID {
		return "", errors.New("the sidecar signed as an unexpected issuer")
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return "", err
	}
	return asciiJSON(compact.String()), nil
}

// asciiJSON escapes non-ASCII characters so the JSON is a valid header value.
func asciiJSON(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x7f:
			b.WriteRune(r)
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&b, "\\\\u%04x\\\\u%04x", hi, lo)
		default:
			fmt.Fprintf(&b, "\\\\u%04x", r)
		}
	}
	return b.String()
}

// Example:
//
//	token, err := vouchwire.VouchSign(vouchwire.Intent{
//		Action:   "http.post",
//		Target:   "partner-api",
//		Resource: "https://api.partner.example/orders",
//	}, 2*time.Minute)
//	req.Header.Set("Vouch-Credential", token)
""",
}


_VERIFIER_SNIPPETS = {
    "python": '''"""Vouch Protocol verifier for FastAPI.

Add `Depends(require_vouch)` to every route an agent can call. For each request
it checks the credential in the Vouch-Credential header: that it was signed with your
issuer's key, that it is inside its validity window, and that the signed action
is one your vouch-policy.json allows. A request that fails any check never
reaches your code.

    pip install vouch-protocol fastapi
"""
import json
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request

import vouch

ISSUER_DID = @@DID_LITERAL@@
# The issuer's public key. Only credentials signed with its private half pass.
ISSUER_PUBLIC_KEY = @@PUBLIC_KEY_JWK_LITERAL@@
@@PQ_KEY_LINES@@POLICY = json.loads(Path(@@POLICY_LITERAL@@).read_text())
# This gate checks the action alone. A rule that says more than an action on
# any target and resource needs vouch.Guard, which checks all of it. So does an
# except in any block, as it can hold for this issuer through a grant.
ALLOWED_ACTIONS = set()
for block in POLICY["rules"]:
    # The policy's rules for this issuer (or every issuer, "*").
    mine = block["did"] in (ISSUER_DID, "*")
    for entry in block["allow"]:
        if set(entry) - {"id", "action", "target", "resource"} or (
            mine
            and (
                not isinstance(entry.get("action"), str)
                or entry["action"] in ("", "*")
                or (entry.get("target"), entry.get("resource")) != ("*", "**")
            )
        ):
            raise SystemExit(
                "This starter gate checks the action alone, and a rule in the policy says more: "
                'an action that is empty or "*", a target other than "*", a resource other than '
                '"**", or another key. '
                "Check calls with vouch.Guard, which reads all of the policy"
            )
        if mine:
            ALLOWED_ACTIONS.add(entry["action"])
MAX_TOKEN_BYTES = 256 * 1024


async def require_vouch(request: Request):
    """Verify the Vouch-Credential header, then check the policy allows its action."""
    tokens = request.headers.getlist("Vouch-Credential")
    if not any(tokens):
        raise HTTPException(401, "Missing Vouch-Credential")
    if len(tokens) > 1:
        raise HTTPException(401, "Send the Vouch-Credential header once")
    token = tokens[0]
    if len(token) > MAX_TOKEN_BYTES:
        raise HTTPException(413, "Vouch-Credential too large")
    ok, passport = @@GATE_CALL@@
    if not ok or passport is None or passport.issuer != ISSUER_DID:
        raise HTTPException(401, "Invalid Vouch-Credential")
    if passport.action not in ALLOWED_ACTIONS:
        raise HTTPException(403, f"The policy does not allow action {passport.action!r}")
    return passport


app = FastAPI()


@app.post("/example")
async def example(passport=Depends(require_vouch)):
    return {"agent": passport.issuer, "action": passport.action}
''',
    "typescript": """/**
 * Vouch Protocol verifier middleware for Express.
 *
 * For each request it checks the credential in the Vouch-Credential header: that it
 * was signed with your issuer's key, that it is inside its validity window, and
 * that the signed action is one your vouch-policy.json allows. A request that fails any check
 * never reaches your routes.
 *
 *   npm install @vouch-protocol-official/sdk
 */
import { readFileSync } from "node:fs";
import type { Request, Response, NextFunction } from "express";
import { verify } from "@vouch-protocol-official/sdk";

const ISSUER_DID = @@DID_LITERAL@@;
// The issuer's public key. Only credentials signed with its private half pass.
const ISSUER_PUBLIC_KEY = @@PUBLIC_KEY_JWK_OBJECT@@;
@@PQ_KEY_LINES@@const POLICY = JSON.parse(readFileSync(@@POLICY_LITERAL@@, "utf-8"));
type Entry = { action: string; target?: unknown; resource?: unknown };
// This gate checks the action alone. A rule that says more than an action on
// any target and resource needs the SDK's Guard, which checks all of it. So
// does an except in any block, as it can hold for this issuer through a grant.
const READ = ["id", "action", "target", "resource"];
const ALLOWED = new Set<string>();
for (const block of POLICY.rules as { did: string; allow: Entry[] }[]) {
  // The policy's rules for this issuer (or every issuer, "*").
  const mine = block.did === ISSUER_DID || block.did === "*";
  for (const entry of block.allow) {
    const more = Object.keys(entry).some((key) => !READ.includes(key));
    const action = entry.action;
    if (more || (mine && (typeof action !== "string" || action === "" || action === "*" || entry.target !== "*" || entry.resource !== "**"))) {
      throw new Error(
        "This starter gate checks the action alone, and a rule in the policy says more: " +
          'an action that is empty or "*", a target other than "*", a resource other than "**", or another key. ' +
          "Check calls with Guard from @vouch-protocol-official/sdk, which reads all of the policy",
      );
    }
    if (mine) ALLOWED.add(action);
  }
}

export async function vouchMiddleware(req: Request, res: Response, next: NextFunction) {
  // rawHeaders holds every header line as it came: name, value, name, value.
  const sent = req.rawHeaders.filter((name, at) => at % 2 === 0 && name.toLowerCase() === "vouch-credential");
  if (sent.length > 1) return res.status(401).send("Send the Vouch-Credential header once");
  const token = req.header("Vouch-Credential");
  if (!token) return res.status(401).send("Missing Vouch-Credential");

  let passport;
  try {
    const result = await verify(token, ISSUER_PUBLIC_KEY@@PQ_VERIFY_ARG@@);
    passport = result.valid === true ? result.passport : null;
  } catch {
    passport = null;
  }
  if (!passport || passport.issuer !== ISSUER_DID) {
    return res.status(401).send("Invalid Vouch-Credential");
  }
  if (!ALLOWED.has(passport.intent.action)) {
    return res.status(403).send("The policy does not allow this action");
  }
  (req as Request & { vouchPassport?: unknown }).vouchPassport = passport;
  next();
}
""",
    "go": """// Vouch Protocol verifier middleware for net/http.
//
// For each request it checks the credential in the Vouch-Credential header: that it
// was signed with your issuer's key, that it is inside its validity window, and
// that the signed action is one your vouch-policy.json allows. A request that fails any check
// never reaches your handler.
//
//	go get github.com/vouch-protocol/vouch/go-sidecar@@PQ_GO_GET@@
package vouchverify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
@@PQ_IMPORT@@
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

const (
	IssuerDID = @@DID_LITERAL@@
	// The issuer's public key. Only credentials signed with its private half pass.
	IssuerPublicKey = @@PUBLIC_KEY_MULTIKEY_LITERAL@@
	policyPath      = @@POLICY_LITERAL@@@@PQ_KEY_CONST@@
)

type passportKey struct{}

// PassportFrom returns the verified credential of a request that passed Middleware.
func PassportFrom(r *http.Request) *signer.CredentialPassport {
	passport, _ := r.Context().Value(passportKey{}).(*signer.CredentialPassport)
	return passport
}

// Middleware rejects every request that does not carry a valid credential for
// an action the policy allows. It returns an error if the issuer key or the
// policy cannot be loaded, so a broken setup never lets requests through.
func Middleware(next http.Handler) (http.Handler, error) {
	algorithm, issuerKey, err := signer.MultikeyDecode(IssuerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("issuer public key: %w", err)
	}
	if algorithm != "Ed25519" {
		return nil, errors.New("issuer public key must be an Ed25519 key")
	}
@@PQ_KEY_LOAD@@	allowed, err := loadAllowed(policyPath)
	if err != nil {
		return nil, err
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.Header.Values("Vouch-Credential")) > 1 {
			http.Error(w, "send the Vouch-Credential header once", http.StatusUnauthorized)
			return
		}
		token := r.Header.Get("Vouch-Credential")
		if token == "" {
			http.Error(w, "missing Vouch-Credential", http.StatusUnauthorized)
			return
		}
		var credential map[string]any
		if err := json.Unmarshal([]byte(token), &credential); err != nil {
			http.Error(w, "invalid Vouch-Credential", http.StatusUnauthorized)
			return
		}
		// VerifyWith remembers each short-lived credential it accepts until it
		// expires, so the same credential cannot be used twice (err is
		// signer.ErrCredentialAlreadyUsed on a second presentation).
		ok, passport, err := signer.VerifyWith(
			credential, signer.WithPublicKey(issuerKey), signer.WithClockSkew(30),@@PQ_VERIFY_OPTION@@
		)
		if err != nil || !ok || passport == nil || passport.Issuer != IssuerDID {
			http.Error(w, "invalid Vouch-Credential", http.StatusUnauthorized)
			return
		}
		if !allowed[passport.Action()] {
			http.Error(w, "the policy does not allow this action", http.StatusForbidden)
			return
		}
		ctx := context.WithValue(r.Context(), passportKey{}, passport)
		next.ServeHTTP(w, r.WithContext(ctx))
	}), nil
}

func loadAllowed(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	var doc struct {
		Rules []struct {
			DID   string           `json:"did"`
			Allow []map[string]any `json:"allow"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	allowed := map[string]bool{}
	for _, block := range doc.Rules {
		mine := block.DID == IssuerDID || block.DID == "*"
		for _, entry := range block.Allow {
			// This gate checks the action alone. A rule that says more than an
			// action on any target and resource needs the policy package's
			// Guard, which checks all of it. So does an except in any block, as
			// it can hold for this issuer through a grant.
			action, _ := entry["action"].(string)
			more := mine && (action == "" || action == "*" || entry["target"] != "*" || entry["resource"] != "**")
			for key := range entry {
				more = more || (key != "id" && key != "action" && key != "target" && key != "resource")
			}
			if more {
				return nil, errors.New("this starter gate checks the action alone, and a rule in the policy says " +
					`more: an action that is empty or "*", a target other than "*", a resource other than "**", or another key. ` +
					"Check calls with the Guard of the go-sidecar policy package, which reads all of the policy")
			}
			if mine {
				allowed[action] = true
			}
		}
	}
	if len(allowed) == 0 {
		return nil, errors.New("the policy allows this issuer no actions")
	}
	return allowed, nil
}
""",
}


#: The heartbeat image the manifest runs: the one this release ships. An older
#: image refuses heartbeats with two signatures.
HEARTBEAT_IMAGE = "ghcr.io/vouch-protocol/heartbeat:5.1.0"


_HEARTBEAT_MANIFEST = """# Vouch Protocol heartbeat vitals services for agent {did}.
#
# Runs {quorum} vitals service(s). Each has its own signing key, made on its first
# start and kept on its own volume, and its own address:
#   vouch-heartbeat-0.vouch-heartbeat:8088 (and -1, -2, ... for more)
# At every interval the agent sends a signed heartbeat to each vitals service
# (POST /heartbeat). A vitals service that accepts it answers with a short-lived,
# signed LivePass. When the heartbeats stop, the live passes run out and
# the agent's trust decays away.
#
# Each vitals service reads what it accepts from the heartbeat.vitalsService section of
# its policy file (the ConfigMap below): it takes heartbeats only from the
# agents named there. A heartbeat carries two signatures. The second key of a
# did:web agent comes from its DID document. For a did:key agent, add
# "--mldsa-key", "DID=KEY" to the args, with the key that
# `vouch whoami --mldsa-key` prints.{quorum_note}
apiVersion: v1
kind: ConfigMap
metadata:
  name: vouch-heartbeat-policy
data:
  vouch-policy.json: |
    {policy_json}
---
apiVersion: v1
kind: Service
metadata:
  name: vouch-heartbeat
spec:
  clusterIP: None
  selector: {{ app: vouch-heartbeat }}
  ports:
    - port: 8088
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: vouch-heartbeat
spec:
  serviceName: vouch-heartbeat
  replicas: {replicas}
  selector:
    matchLabels: {{ app: vouch-heartbeat }}
  template:
    metadata:
      labels: {{ app: vouch-heartbeat }}
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        fsGroup: 10001
        fsGroupChangePolicy: OnRootMismatch
        seccompProfile: {{ type: RuntimeDefault }}
      containers:
        - name: vitals service
          image: {image}
          args: ["--host", "0.0.0.0", "--create-identity", "--policy", "/etc/vouch/vouch-policy.json"]
          ports:
            - containerPort: 8088
          readinessProbe:
            httpGet: {{ path: /healthz, port: 8088 }}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {{ drop: [ALL] }}
          resources:
            requests: {{ cpu: 50m, memory: 128Mi }}
            limits: {{ cpu: 500m, memory: 512Mi }}
          volumeMounts:
            - name: data
              mountPath: /data
            - name: policy
              mountPath: /etc/vouch
              readOnly: true
      volumes:
        - name: policy
          configMap:
            name: vouch-heartbeat-policy
  volumeClaimTemplates:
    - metadata:
        name: data
      spec:
        accessModes: ["ReadWriteOnce"]
        resources:
          requests:
            storage: 16Mi
"""

_HEARTBEAT_QUORUM_NOTE = """
#
# Regulated tier: each of these {quorum} vitals services checks the heartbeats on its
# own and returns its own signed live pass. A verifier can require current
# live passes from at least {need} of the {quorum} before it trusts the session,
# checking each one with vouch.heartbeat.live_pass.verify_live_pass and that
# vitals service's two public keys. The service prints them when it starts, as
# "keys": "DID=KEY" in its first log line."""


def _heartbeat_manifest(did: str, quorum: int) -> str:
    """The Kubernetes manifest for `quorum` heartbeat vitals services of agent `did`."""
    note = _HEARTBEAT_QUORUM_NOTE.format(quorum=quorum, need=quorum // 2 + 1) if quorum > 1 else ""
    policy = {"version": 1, "heartbeat": {"vitalsService": {"agents": [did]}}}
    return _HEARTBEAT_MANIFEST.format(
        did=did,
        quorum=quorum,
        replicas=quorum,
        quorum_note=note,
        image=HEARTBEAT_IMAGE,
        policy_json=json.dumps(policy, separators=(",", ":")),
    )


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


def _next_step_index(state: OnboardState) -> Optional[int]:
    for i, slug in enumerate(STEP_SLUGS):
        if state.steps[slug].status != "done" and state.steps[slug].status != "skipped":
            return i
    return None


def _print_summary(state: OnboardState, io: WizardIO) -> None:
    io.out("")
    io.out("─── Summary ───")
    io.out(f"  DID:         {state.did}")
    io.out(f"  Tier:        {state.tier}")
    io.out(f"  Policy:      {state.policy_path} ({state.action_preset})")
    io.out(f"  Tool wrap:   vouch-toolwire.{_ext(state.toolwire_lang)}")
    io.out(f"  Verifier:    vouch-verifier.{_ext(state.verifier_lang)}")
    if state.steps["heartbeat"].status == "done":
        io.out(f"  Heartbeat:   vouch-heartbeat.yaml (quorum {state.heartbeat_quorum})")
    elif state.steps["heartbeat"].status == "skipped":
        io.out("  Heartbeat:   skipped")
    io.out("")
    io.out("Next:")
    io.out(f"  1. Publish did.json at https://{state.domain}/.well-known/did.json")
    io.out("  2. Start the sidecar next to your agent:")
    io.out(f"       {_sidecar_command(state)}")
    io.out("  3. Wrap your tools with the tool wrapper and add the verifier to your API.")


def _sidecar_command(state: OnboardState, policy: Optional[str] = None) -> str:
    """The command that starts the sidecar with this run's identity and policy.

    The sidecar finds the identity's key in the keystore by its DID, so there
    is no key to pass. The policy holds the rules for its DID and, when the
    did.json this run wrote lists the post-quantum key, ``signing.hybrid``.
    """
    did = state.did or "did:web:agent.acme.example"
    if policy is not None:
        return f"vouch sidecar --did {did} --policy {policy}"
    policy = state.policy_path or "vouch-policy.json"
    return f'vouch sidecar --did {did} --policy "{policy}"'


def _ext(lang: Optional[str]) -> str:
    return {"python": "py", "typescript": "ts", "go": "go"}.get(lang or "python", "py")


def run_wizard(
    *,
    resume: bool = False,
    reset: bool = False,
    interactive: bool = True,
    dry_run: bool = False,
    out_dir: str = ".",
    preset_answers: Optional[Dict[str, str]] = None,
    post_quantum: bool = True,
    no_passphrase: bool = False,
    argv: Optional[List[str]] = None,
) -> int:
    """Run the onboarding wizard. Returns 0 on success.

    By default the DID document lists the identity's post-quantum key and
    the sidecar signs with both proofs. ``post_quantum=False`` leaves the key
    out and turns signing.hybrid off.
    """
    if reset:
        if reset_state():
            print("Removed prior onboarding state.")
        else:
            print("No prior onboarding state to remove.")

    state = load_state() if resume or not reset else None
    if state is None:
        state = OnboardState(out_dir=out_dir)
    else:
        state.out_dir = out_dir
    state.post_quantum = bool(post_quantum)

    io = WizardIO(
        interactive=interactive,
        dry_run=dry_run,
        answers=dict(preset_answers or {}),
        no_passphrase=no_passphrase,
        argv=list(argv or ["onboard"]),
    )

    if interactive:
        io.out(BANNER)
        io.out("Press Ctrl+C any time. Re-run with --resume to pick up where you left off.")
    if state.completed_at:
        io.out(f"Prior run already completed at {state.completed_at}. Use --reset to start over.")
        return 0

    start_at = _next_step_index(state) or 0
    for i in range(start_at, len(STEPS)):
        slug = STEP_SLUGS[i]
        try:
            STEPS[i](state, io)
        except KeyboardInterrupt:
            io.out("\nInterrupted. State saved; resume with `vouch onboard --resume`.")
            save_state(state)
            return 130
        if state.steps[slug].status not in {"skipped"}:
            state.steps[slug] = StepRecord(status="done", completed_at=_now_iso())
        if not dry_run:
            save_state(state)

    state.completed_at = _now_iso()
    if not dry_run:
        save_state(state)
    _print_summary(state, io)
    return 0


# ---------------------------------------------------------------------------
# CLI integration helper (called by vouch.cli.cmd_onboard)
# ---------------------------------------------------------------------------


def cmd_onboard(args: argparse.Namespace) -> int:
    quick = getattr(args, "quick", False)
    domain_supplied = bool(getattr(args, "domain", None))
    preset: Dict[str, str] = {}
    if domain_supplied:
        preset["domain"] = args.domain
    if getattr(args, "tier", None):
        preset["tier"] = args.tier
    if getattr(args, "lang", None):
        preset["toolwire_lang"] = args.lang
        preset["verifier_lang"] = args.lang

    # Quick mode: run start-to-finish with no questions. Every other field
    # already has a recommended default; domain is the only one that does not,
    # so seed a placeholder the summary tells the user to replace.
    if quick and not domain_supplied:
        preset.setdefault("domain", "agent.example")

    try:
        rc = run_wizard(
            resume=getattr(args, "resume", False),
            # Quick mode always starts fresh so re-running it just works instead of
            # short-circuiting on a prior completed run.
            reset=getattr(args, "reset", False) or quick,
            interactive=not (getattr(args, "non_interactive", False) or quick),
            dry_run=getattr(args, "dry_run", False),
            out_dir=getattr(args, "out_dir", ".") or ".",
            preset_answers=preset,
            post_quantum=bool(getattr(args, "post_quantum", True)),
            no_passphrase=bool(getattr(args, "no_passphrase", False)),
            argv=list(getattr(args, "argv_given", None) or ["onboard"]),
        )
    except (ValueError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2

    if rc == 0 and quick and not domain_supplied:
        print(
            "\nNote: used the placeholder domain 'agent.example'. "
            "Re-run with --domain your.domain to bind the identity to a real host."
        )
    return rc
