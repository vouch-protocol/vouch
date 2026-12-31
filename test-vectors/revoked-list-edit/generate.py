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

#: The policy pins the key of the company that gives the grant, so its
#: signature can be checked with no DID document fetched. The grant carries
#: the Ed25519 proof alone, so the policy does not require the post-quantum
#: one.
TRUST = '{"allowAnyIssuer": true, "keys": {"did:web:company.example": "%s"}}'
CREDENTIAL = '{"requirePostQuantum": false}'

POLICY_NAMED = (
    '{\n  "version": 1,\n  "trust": ' + TRUST + ",\n"
    '  "credential": ' + CREDENTIAL + ",\n"
    '  "checks": {"revokedList": "vouch-revoked.json"}\n}\n'
)
POLICY_PLAIN = '{"version": 1, "trust": ' + TRUST + ', "credential": ' + CREDENTIAL + "}\n"
POLICY_CHECKS = (
    '{\n  "version": 1,\n  "trust": ' + TRUST + ",\n"
    '  "credential": ' + CREDENTIAL + ",\n"
    '  "checks": {\n    "chain": "optional"\n  }\n}\n'
)

#: What each refusal's message holds, in every SDK.
WORDS = {
    "gone": "is not there",
    "link": "leads nowhere",
    "others": "can be changed by other users",
    "folder": "other users can change files in this folder",
    "unconfirmed": "could not be confirmed as its issuer signed it",
    "text": "as a path",
}


def _helpers():
    """Fixed keys and a fixed clock, from the verify-decision generator."""
    import importlib.util

    path = HERE.parent / "verify-decision" / "generate.py"
    spec = importlib.util.spec_from_file_location("vouch_verify_decision_vector", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def signed_grant():
    """The company's grant to OTHER, signed with a fixed key, and its key."""
    h = _helpers()
    company = h.Party(31, COMPANY)
    intent = {"action": "read", "resource": "reports/**", "delegatee": OTHER}
    made = h.sign(
        company,
        intent,
        seconds=23241600,  # until 2027-01-25
        credential_id="urn:uuid:00000000-0000-4000-8000-000000000041",
    )
    return h.resign(company, made), company.multikey


def list_text(*entries):
    from vouch.policy._revoked import _list_text

    return _list_text(list(entries))


def build():
    import copy

    from vouch.delegation.grants import _rule

    grant_signed, key = signed_grant()
    policies = {
        "named": POLICY_NAMED % key,
        "plain": POLICY_PLAIN % key,
        "checks": POLICY_CHECKS % key,
    }
    changed_grant = copy.deepcopy(grant_signed)
    changed_grant["credentialSubject"]["intent"]["resource"] = "**"
    GRANT = grant_signed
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
            "policy": policies["plain"],
            "list": None,
            "what": KEY,
            "entry": agent,
        },
        {
            "name": "a policy with checks and no list yet",
            "policy": policies["checks"],
            "list": None,
            "what": GRANT,
            "entry": grant,
        },
        {
            "name": "undo at a policy with no list yet",
            "policy": policies["plain"],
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
        {
            "name": "a grant given as its file",
            "list": empty,
            "what": None,
            "grantFile": "grant.json",
            "grant": GRANT,
            "entry": grant,
        },
        {
            "name": "a grant file's path given as text",
            "list": empty,
            "what": None,
            "textFile": "grant.json",
            "grant": GRANT,
            "entry": None,
        },
        {
            "name": "a changed grant is refused",
            "list": empty,
            "what": changed_grant,
            "entry": None,
        },
        {
            "name": "a folder others may change",
            "list": empty,
            "folderMode": "0777",
            "what": KEY,
            "entry": agent,
        },
    ]
    for case in cases:
        case.setdefault("policy", policies["named"])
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
    """What Python does with the case: its entry (for a refusal of what is
    named) and then ``change()``."""
    from vouch.exceptions import PolicyError
    from vouch.policy import load_policy
    from vouch.policy._revoked import RevokedListGone, _SEEN, change
    from vouch.policy.revoking import RevokeError, calls_in_code, entry_for

    with tempfile.TemporaryDirectory() as folder:
        policy, path = set_up(Path(folder), case)
        _SEEN.clear()
        error, changed = None, False
        try:
            if case["entry"] is None:
                what = case["what"] if case.get("textFile") is None else what_of(folder, case)
                entry_for(
                    what,
                    undo=case["undo"],
                    policy=load_policy(str(policy), env={}),
                    broken=[],
                    calls=calls_in_code("guard."),
                )
                raise AssertionError("a refusal was expected")
            done = change(str(policy), case["entry"], undo=case["undo"], new=case["new"])
            changed = done.changed
        except RevokeError as e:
            error = next(kind for kind, words in WORDS.items() if words in str(e))
        except RevokedListGone as e:
            error = "link" if os.path.lexists(e.path) else "gone"
        except PolicyError as e:
            words = str(e)
            error = next(kind for kind in ("link", "folder", "others") if WORDS[kind] in words)
        finally:
            os.chmod(folder, 0o700)
        listed = path.read_text() if path.exists() else None
        return {
            "changed": changed,
            "list": listed,
            "policy": policy.read_text(),
            "error": error,
        }


def what_of(folder, case):
    """The text a case names a file with: its whole path."""
    return str(Path(folder).resolve() / case["textFile"])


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
    for named in (case.get("grantFile"), case.get("textFile")):
        if named is not None:
            (folder / named).write_text(json.dumps(case["grant"]))
            os.chmod(folder / named, 0o600)
    if "folderMode" in case:
        os.chmod(folder, int(case["folderMode"], 8))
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
