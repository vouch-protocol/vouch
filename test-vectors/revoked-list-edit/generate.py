"""
Generate the revoked-list-edit vector (test-vectors/revoked-list-edit/vector.json):
how a server's revoked list file changes when an agent or a grant is put on it
or taken off, the same bytes in every SDK.

``vouch revoke`` (Python's ``vouch.policy._revoked.change``) writes these files,
and so do ``Guard.revoke`` and ``Guard.unrevoke`` in every SDK, through the
Rust core (``vouch_revoked_list_file``) or, in Node, through the core's
``revokedEntry`` and ``revokedChange`` rules.

Each case sets up one folder:

- ``policy``: the text of ``vouch-policy.json``, written with mode 0600;
- ``list``: the text of the list (``vouch-revoked.json``), or null for none;
- ``listMode``: the list's mode, when it is not 0600;
- ``listLink``: ``"nowhere"`` for a list that is a link to a file that is not
  there, or ``"file"`` for a link to ``real-list.json`` in the same folder,
  which holds ``list``.

Then it asks for ``what`` (a DID or a grant) to be revoked, or taken off with
``undo``, at the time ``now``. ``new`` makes a list the policy names and that is
not there. ``entry`` is what Python puts on the list for ``what``.

``expect`` is what follows: ``changed``; ``list``, the list's text afterwards
(read through a link), or null when there is none; ``policy``, the policy's
text afterwards; and ``error``, null or the kind of refusal: ``gone`` (the list
the policy names is not there), ``link`` (a link that leads nowhere) or
``others`` (other users may change the list). A refusal changes no file.

A list owned by another user is refused like ``others``; only root could set
one up, so it is not a case here.

Run from the repository root:

    PYTHONPATH=. python test-vectors/revoked-list-edit/generate.py
"""

import json
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
NOW = "2026-12-26T10:00:00Z"
KEY = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
OTHER = "did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG"
COMPANY = "did:web:company.example"

POLICY_NAMED = (
    '{\n  "version": 1,\n  "trust": {"allowAnyIssuer": true},\n'
    '  "checks": {"revokedList": "vouch-revoked.json"}\n}\n'
)
POLICY_PLAIN = '{"version": 1, "trust": {"allowAnyIssuer": true}}\n'
POLICY_CHECKS = (
    '{\n  "version": 1,\n  "trust": {"allowAnyIssuer": true},\n'
    '  "checks": {\n    "chain": "optional"\n  }\n}\n'
)

GRANT = {
    "issuer": COMPANY,
    "validFrom": "2026-12-26T09:00:00Z",
    "validUntil": "2027-01-25T09:00:00Z",
    "credentialSubject": {
        "id": COMPANY,
        "intent": {"action": "read", "resource": "reports/**", "delegatee": OTHER},
    },
}


def list_text(*entries):
    from vouch.policy._revoked import _list_text

    return _list_text(list(entries))


def build():
    from vouch.delegation.grants import _rule

    digest = _rule("contentDigest", grant=GRANT)
    agent = {"did": KEY, "at": NOW}
    grant = {
        "grant": digest,
        "issuer": COMPANY,
        "delegatee": OTHER,
        "until": GRANT["validUntil"],
        "at": NOW,
    }
    earlier = {"did": OTHER, "at": "2026-12-20T08:00:00Z"}
    empty = list_text()
    cases = [
        {"name": "add a DID", "list": list_text(earlier), "what": KEY, "entry": agent},
        {"name": "add a grant", "list": empty, "what": GRANT, "entry": grant},
        {
            "name": "add a DID written with its key's fragment",
            "list": empty,
            "what": KEY + "#key-1",
            "entry": agent,
        },
        {
            "name": "undo",
            "list": list_text(earlier, agent),
            "what": KEY,
            "entry": agent,
            "undo": True,
        },
        {
            "name": "undo a grant by its digest",
            "list": list_text(grant, earlier),
            "what": digest,
            "entry": {"grant": digest},
            "undo": True,
        },
        {"name": "already there", "list": list_text(agent), "what": KEY, "entry": agent},
        {
            "name": "undo of what is not on the list",
            "list": list_text(earlier),
            "what": KEY,
            "entry": agent,
            "undo": True,
        },
        {"name": "list missing with new", "list": None, "what": KEY, "entry": agent, "new": True},
        {"name": "list missing", "list": None, "what": KEY, "entry": agent},
        {
            "name": "a policy with no list yet",
            "policy": POLICY_PLAIN,
            "list": None,
            "what": KEY,
            "entry": agent,
        },
        {
            "name": "a policy with checks and no list yet",
            "policy": POLICY_CHECKS,
            "list": None,
            "what": GRANT,
            "entry": grant,
        },
        {
            "name": "undo at a policy with no list yet",
            "policy": POLICY_PLAIN,
            "list": None,
            "what": KEY,
            "entry": agent,
            "undo": True,
        },
        {
            "name": "a list that others may change",
            "list": list_text(earlier),
            "listMode": "0666",
            "what": KEY,
            "entry": agent,
        },
        {
            "name": "a link that leads nowhere",
            "list": None,
            "listLink": "nowhere",
            "what": KEY,
            "entry": agent,
        },
        {
            "name": "a link that leads nowhere with new",
            "list": None,
            "listLink": "nowhere",
            "what": KEY,
            "entry": agent,
            "new": True,
        },
        {
            "name": "a link to a list in the same folder",
            "list": list_text(earlier),
            "listLink": "file",
            "what": KEY,
            "entry": agent,
        },
    ]
    for case in cases:
        case.setdefault("policy", POLICY_NAMED)
        case.setdefault("undo", False)
        case.setdefault("new", False)
        case["expect"] = run(case)
    return {
        "description": __doc__.split("Run from")[0].strip(),
        "version": "1.0",
        "now": NOW,
        "cases": cases,
    }


def run(case):
    """What Python's change() does with the case."""
    from vouch.exceptions import PolicyError
    from vouch.policy._revoked import RevokedListGone, _SEEN, change

    with tempfile.TemporaryDirectory() as folder:
        policy, path = set_up(Path(folder), case)
        _SEEN.clear()
        try:
            done = change(str(policy), case["entry"], undo=case["undo"], new=case["new"])
            error, changed = None, done.changed
        except RevokedListGone as e:
            error, changed = ("link" if os.path.lexists(e.path) else "gone"), False
        except PolicyError as e:
            words = str(e)
            error = "link" if "leads nowhere" in words else "others"
            assert error == "link" or "can be changed by other users" in words, words
            changed = False
        listed = path.read_text() if path.exists() else None
        return {
            "changed": changed,
            "list": listed,
            "policy": policy.read_text(),
            "error": error,
        }


def set_up(folder, case):
    """The case's folder. Returns the policy file and the list."""
    policy = folder / "vouch-policy.json"
    policy.write_text(case["policy"])
    os.chmod(policy, 0o600)
    path = folder / "vouch-revoked.json"
    link = case.get("listLink")
    if link == "nowhere":
        path.symlink_to(folder / "gone.json")
    elif link == "file":
        (folder / "real-list.json").write_text(case["list"])
        os.chmod(folder / "real-list.json", 0o600)
        path.symlink_to("real-list.json")
    elif case["list"] is not None:
        path.write_text(case["list"])
        os.chmod(path, int(case.get("listMode", "0600"), 8))
    return policy, path


def main():
    vector = build()
    text = json.dumps(vector, indent=2, ensure_ascii=False) + "\n"
    out = HERE / "vector.json"
    if "--check" in sys.argv:
        if out.read_text() != text:
            print(f"{out} is out of date: run {Path(__file__).name}", file=sys.stderr)
            sys.exit(1)
        return
    out.write_text(text)
    print(f"wrote {out} ({len(vector['cases'])} cases)")


if __name__ == "__main__":
    main()
