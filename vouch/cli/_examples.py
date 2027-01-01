"""Worked examples for every ``vouch`` command.

``vouch <command> --help`` prints them under "Examples", and the developer
reference on the website lists them. Each entry is the command line and one
plain sentence about what it does. ``runs`` marks the examples the test suite
runs as written, in order, in an empty home folder; the others start a server,
reach the network or need files from an earlier step, and are checked by
parsing them with the real parser instead.
"""

from __future__ import annotations

import argparse
from typing import Dict, List, NamedTuple


class Example(NamedTuple):
    command: str
    says: str
    runs: bool = False


#: Examples by command path ("policy init" for ``vouch policy init``).
EXAMPLES: Dict[str, List[Example]] = {
    "init": [
        Example(
            "vouch init --yes", "Make a did:key identity and save it, with no questions.", True
        ),
        Example(
            "vouch init --domain agents.acme.com",
            "Make a did:web identity for your own domain.",
        ),
        Example("vouch init --env", "Print the saved identity as environment variables.", True),
    ],
    "whoami": [
        Example("vouch whoami", "Print the DID of the saved identity.", True),
        Example(
            "vouch whoami --keys > agent.txt",
            "Write the line that names you and your keys, for whoever gives you permission.",
            True,
        ),
    ],
    "unsigned": [
        Example(
            "vouch unsigned",
            "Print what a signed call does when it cannot be signed: refuse or run.",
        ),
        Example(
            "vouch unsigned run",
            "Print the one line that lets such calls run unsigned, to run with sudo.",
        ),
        Example("vouch unsigned refuse", "Print the line that refuses such calls again."),
    ],
    "did-document": [
        Example(
            "vouch did-document --out did.json",
            "Write the DID document to host at /.well-known/did.json.",
            True,
        ),
        Example(
            "vouch did-document --post-quantum --out did.json",
            "Also list the post-quantum key, for an identity that signs with both proofs.",
        ),
    ],
    "did-log": [
        Example(
            "vouch did-log --out did.jsonl",
            "Write the did:webvh log of a did:webvh identity, to host next to it.",
        ),
    ],
    "sign": [
        Example(
            "vouch sign read > credential.json",
            "Sign the action read and save the credential.",
            True,
        ),
        Example(
            'vouch sign \'{"action": "charge", "target": "billing-api", "resource": "invoices/42"}\' --json --valid-for 2m',
            "Sign a whole intent, valid for two minutes.",
            True,
        ),
        Example(
            "vouch sign read --header",
            "Print the credential as a Vouch-Credential header line.",
            True,
        ),
    ],
    "delegate": [
        Example(
            "vouch delegate --to did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK "
            "--action read --resource reports --valid-for 8h --out grant.json",
            "Let another agent read reports and anything under reports/ (reports/q3, for"
            " example) for eight hours, and save the grant to hand it.",
            True,
        ),
        Example(
            "vouch delegate --to did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK "
            "--action read --resource reports --valid-for 30d "
            "--status-list https://acme.com/status/agents.json --out grant.json",
            "The same for 30 days, with a place in a list on your website, so you can take the "
            "grant back on every server.",
        ),
    ],
    "bind": [
        Example(
            "vouch bind spiffe://example.org/alice",
            "Say that your agent runs in the workspace alice, and write that to bindings.json, "
            "the file a server that checks workspaces reads.",
            True,
        ),
    ],
    "keys convert": [
        Example(
            'vouch keys convert --from-keystore "$(vouch whoami)" --out key.json',
            "Write the saved identity as a key file the sidecar reads.",
            True,
        ),
    ],
    "audit export": [
        Example(
            "vouch audit export robot-audit.jsonl --format bigquery --out robot-actions",
            "Check a robot's audit trail, then write robot-actions.ndjson and "
            "robot-actions.schema.json, ready for 'bq load'.",
        ),
    ],
    "verify": [
        Example(
            "vouch verify credential.json",
            "Check a credential's signature, time window and chain.",
            True,
        ),
        Example("vouch verify credential.json --json", "The same check, as JSON.", True),
        Example(
            "vouch verify credential.json --trust acme.com",
            "Accept a delegation chain only when it starts at acme.com.",
        ),
        Example(
            "vouch verify credential.json --trust agent.txt",
            "Check another agent's did:key credential with the keys file it sent you "
            "(vouch whoami --keys > agent.txt).",
        ),
    ],
    "history": [
        Example(
            "vouch history did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "Show one agent's timeline from this machine's flight recorder and vitals service data.",
        ),
        Example(
            "vouch history did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK "
            "--audit-trail audit.jsonl --audit-head audit-head.json "
            "--audit-head-key z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK --json",
            "Check an audit trail against the signed head its keeper made, and print JSON.",
        ),
        Example(
            "vouch history did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK "
            "--grants ./grants --key did:web:boss.example.com=z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "Check the grants the agent gave and got, trusting the named issuer's key.",
        ),
    ],
    "trust": [
        Example(
            "vouch trust acme.com",
            "Trust delegation chains that start at did:web:acme.com. In a folder with a "
            "vouch-policy.json, that file is changed; anywhere else, your own policy.",
            True,
        ),
        Example(
            "vouch trust root.txt",
            "Trust the did:key identity whose owner made root.txt with vouch whoami --keys.",
        ),
        Example("vouch trust", "List the roots you trust.", True),
    ],
    "untrust": [
        Example(
            "vouch untrust acme.com", "Stop trusting chains that start at did:web:acme.com.", True
        ),
    ],
    "revoke": [
        Example(
            "vouch revoke did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK "
            "--policy vouch-policy.json",
            "Stop this agent at your server, from its next call on.",
        ),
        Example(
            "vouch revoke grant.json",
            "Take back one grant, and every grant made from it.",
        ),
        Example(
            "vouch revoke robot-card.stop.json",
            "On a device that counts a job on its own: stop the job there with the owner's "
            "signed stop file.",
        ),
        Example("vouch revoke", "List what is stopped."),
        Example(
            "vouch revoke --undo did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "Let the agent in again.",
        ),
    ],
    "policy init": [
        Example(
            "vouch policy init --root yourcompany.com",
            "Write a policy: anyone with a grant from yourcompany.com may "
            "call, and may do what the grant allows.",
            True,
        ),
        Example(
            "vouch policy init --root yourcompany.com --action read --resource reports",
            "The same, and only to read reports and anything under reports/.",
        ),
        Example(
            "vouch policy init --root yourcompany.com --target billing-api",
            "The same for an HTTP API: callers sign for the name billing-api.",
        ),
        Example(
            "vouch policy init --signer --action read,send_email",
            "Write the policy of a signer: this machine's own identity may sign those two actions "
            "and nothing else.",
        ),
    ],
    "policy check": [
        Example(
            "vouch policy check", "Load ./vouch-policy.json and list every problem in it.", True
        ),
        Example(
            "vouch policy check vouch-policy.json --show",
            "Also print the policy with every default filled in.",
            True,
        ),
    ],
    "git init": [
        Example("vouch git init", "Sign your git commits with your Vouch Protocol identity."),
    ],
    "git status": [
        Example("vouch git status", "Show whether commit signing is set up in this repository."),
    ],
    "git verify": [
        Example("vouch git verify -n 20", "Check the signatures on the last 20 commits."),
        Example(
            "vouch git verify --strict", "Fail when any of the last 10 commits does not verify."
        ),
    ],
    "media sign": [
        Example(
            'vouch media sign photo.jpg -o photo-signed.jpg --title "Launch photo"',
            "Sign an image and write the signed copy.",
        ),
    ],
    "media verify": [
        Example("vouch media verify photo-signed.jpg", "Check the signature on a signed image."),
        Example("vouch media verify photo-signed.jpg --json", "The same check, as JSON."),
    ],
    "media serve": [
        Example("vouch media serve --port 21001", "Run the media signing server on this machine."),
    ],
    "root init": [
        Example(
            'vouch root init --name "Acme Robotics" --yes --out root-of-trust.json',
            "Make a root of trust and write its credential.",
            True,
        ),
    ],
    "root recognize": [
        Example(
            "vouch root recognize --issuer did:web:issuer.acme.com --out recognition.json",
            "Recognize an issuer so it may vouch for agents under your root.",
        ),
    ],
    "root issue-identity": [
        Example(
            "vouch root issue-identity --subject did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK "
            "--attr owner=Acme --out identity.json",
            "Issue an identity credential for an agent, as a recognized issuer.",
        ),
    ],
    "root verify-chain": [
        Example(
            "vouch root verify-chain --identity identity.json --recognition recognition.json "
            "--root did:web:acme.com",
            "Check that an agent's identity leads back to your pinned root.",
        ),
    ],
    "agent enroll": [
        Example(
            "vouch agent enroll --recognition recognition.json --attr owner=Acme --yes",
            "Make a new agent identity and write a bundle a verifier can check.",
        ),
    ],
    "agent verify": [
        Example(
            "vouch agent verify --bundle identity-bundle.json --root did:web:acme.com",
            "Check an agent's identity bundle against your pinned root.",
        ),
    ],
    "scan": [
        Example(
            "vouch scan .", "Look for agent credentials and keys left in the files here.", True
        ),
        Example(
            "vouch scan . --json --exit-nonzero-on high", "The same scan for CI, as JSON.", True
        ),
    ],
    "attribute record": [
        Example(
            "vouch attribute record app.py --after-file app.py --model my-model",
            "Record that an AI model wrote the current text of app.py.",
        ),
    ],
    "attribute hook": [
        Example(
            "vouch attribute hook < event.json",
            "Record an edit from a Claude Code tool event.",
        ),
    ],
    "attribute finalize": [
        Example(
            "vouch attribute finalize --out attribution.json",
            "Sign the attribution manifest for this session.",
        ),
    ],
    "attribute blame": [
        Example(
            "vouch attribute blame app.py", "Show who wrote each line of app.py: a person or an AI."
        ),
    ],
    "attribute verify": [
        Example(
            "vouch attribute verify --manifest attribution.json --check-files",
            "Check a signed manifest and that the files still match it.",
        ),
    ],
    "trifecta": [
        Example(
            "vouch trifecta --scopes read_email,browse_web",
            "Check a set of scopes for the lethal trifecta. It exits with 1 when they hold all three legs.",
            True,
        ),
    ],
    "grade": [
        Example(
            "vouch grade agent.example.com", "Grade how a domain publishes its agent identity."
        ),
        Example(
            "vouch grade agent.example.com --badge grade.svg",
            "Also write an SVG badge with the grade.",
        ),
    ],
    "connect": [
        Example(
            "VOUCH_GRANT=grant.json vouch connect https://tools.example.org/mcp",
            "Set up your AI assistant's connection to a protected server, under your grant.",
        ),
        Example(
            "vouch connect --target files -- python3 server.py",
            "The same for a server that is a program on this machine.",
        ),
        Example("vouch connect", "List the connections you have saved."),
    ],
    "job": [
        Example(
            'vouch job "Fix the login bug and email Asha when done" --tools tools.json -- python agent.py',
            "Turn the prompt into a job card, show it, and run the agent under it on Yes.",
        ),
        Example("vouch job", "Show the jobs on this computer, their counts and waiting requests."),
        Example("vouch job approve 7", "Say yes to request 7, once, for that exact call."),
        Example(
            "vouch revoke st_...",
            "Stop a job by the id vouch job prints: every call under its card is refused.",
        ),
    ],
    "run": [
        Example(
            "vouch run --plan -- python3 agent.py",
            "Show the fence an agent would run inside, without running it.",
        ),
        Example(
            "vouch run --ro ~/datasets -- python3 agent.py",
            "Run an agent that may read ~/datasets and change only the current folder.",
        ),
    ],
    "mcp-signer": [
        Example(
            "vouch mcp-signer --policy vouch-policy.json",
            "Run the MCP signer server with a policy file.",
        ),
    ],
    "sidecar": [
        Example(
            "vouch sidecar --policy vouch-policy.json",
            "Run the signing sidecar on 127.0.0.1:8877 for the saved identity.",
        ),
        Example(
            "vouch sidecar --key key.json --policy vouch-policy.json --port 9000",
            "Run it with a key file, on another port.",
        ),
    ],
    "vitals": [
        Example(
            "vouch vitals --dev --did did:web:localhost",
            "Run a heartbeat vitals service with a throwaway key, for a local trial.",
        ),
        Example(
            "vouch vitals --policy vouch-policy.json --host 0.0.0.0 --port 8090",
            "Run a vitals service for agents on other machines, behind a TLS proxy.",
        ),
    ],
    "onboard": [
        Example(
            "vouch onboard --quick", "Make a working agent setup with every recommended default."
        ),
        Example(
            "vouch onboard --quick --post-quantum --out-dir agent-setup",
            "The same, signing with both proofs, written to agent-setup.",
        ),
    ],
}


def epilog_text(examples: List[Example]) -> str:
    """The "Examples" block shown at the end of ``--help``."""
    lines = ["Examples:"]
    for example in examples:
        lines.append(f"  {example.command}")
        lines.append(f"      {example.says}")
    return "\n".join(lines)


class _HelpFormatter(argparse.HelpFormatter):
    """Wraps one-paragraph text as usual and keeps text with line breaks
    (the examples, and epilogs written line by line) exactly as written."""

    def _fill_text(self, text: str, width: int, indent: str) -> str:
        if "\n" in text:
            return "".join(indent + line for line in text.splitlines(keepends=True))
        return super()._fill_text(text, width, indent)


def attach(parser: argparse.ArgumentParser, path: str = "") -> None:
    """Add the examples to the help of every command under ``parser``."""
    for action in parser._actions:
        if not isinstance(action, argparse._SubParsersAction):
            continue
        for name, sub in action.choices.items():
            full = f"{path} {name}".strip()
            examples = EXAMPLES.get(full)
            if examples and "Examples:" not in (sub.epilog or ""):
                block = epilog_text(examples)
                sub.epilog = f"{sub.epilog.rstrip()}\n\n{block}" if sub.epilog else block
                sub.formatter_class = _HelpFormatter
            attach(sub, full)


__all__ = ["EXAMPLES", "Example", "attach", "epilog_text"]
