"""Tests for the lethal-trifecta capability linter."""

import json
import re

import pytest

from vouch import Signer, _corecall, generate_identity
from vouch.cli import main as cli_main
from vouch.tools import trifecta as tri


def test_two_legs_is_safe():
    # Private data + untrusted input, but no exfiltration: not lethal.
    result = tri.analyze(["read_database", "fetch_url"])
    assert result.lethal is False
    assert tri.PRIVATE_DATA in result.present
    assert tri.UNTRUSTED_INPUT in result.present
    assert tri.EXFILTRATION not in result.present


def test_all_three_is_lethal():
    result = tri.analyze(["read_database", "browse_web", "send_email"])
    assert result.lethal is True
    assert result.present.issuperset(tri.CATEGORIES)
    assert result.missing == set()


def test_single_capability_multiple_categories():
    # read_email is both private data and untrusted input.
    cats = tri.classify_capability("read_email")
    assert tri.PRIVATE_DATA in cats
    assert tri.UNTRUSTED_INPUT in cats


def test_unclassified_capabilities_listed():
    result = tri.analyze(["frobnicate_widget"])
    assert result.lethal is False
    assert "frobnicate_widget" in result.unclassified


def test_contributing_maps_capabilities():
    result = tri.analyze(["query_db", "scrape_site", "http_post"])
    assert "query_db" in result.contributing[tri.PRIVATE_DATA]
    assert "scrape_site" in result.contributing[tri.UNTRUSTED_INPUT]
    assert "http_post" in result.contributing[tri.EXFILTRATION]


def test_custom_rules_extend_classification():
    rules = {
        tri.PRIVATE_DATA: {"ledger"},
        tri.UNTRUSTED_INPUT: {"feed"},
        tri.EXFILTRATION: {"broadcast"},
    }
    result = tri.analyze(["ledger", "feed", "broadcast"], rules=rules)
    assert result.lethal is True


def test_analyze_credential_extracts_capabilities():
    ident = generate_identity(domain="agent.example.com")
    signer = Signer(private_key=ident.private_key_jwk, did=ident.did)
    # A credential whose intent reads private data; add scopes for the other legs.
    cred = signer.sign(
        intent={
            "action": "read_database",
            "target": "users",
            "resource": "https://api.example.com/users",
        }
    )
    cred["credentialSubject"]["scope"] = ["browse_web", "send_email"]
    result = tri.analyze_credential(cred)
    assert result.lethal is True


def test_credential_without_trifecta_is_safe():
    ident = generate_identity(domain="agent.example.com")
    signer = Signer(private_key=ident.private_key_jwk, did=ident.did)
    cred = signer.sign(
        intent={
            "action": "read_file",
            "target": "config",
            "resource": "https://api.example.com/config",
        }
    )
    result = tri.analyze_credential(cred)
    assert result.lethal is False


# ---------------------------------------------------------------------------
# Every form a grant writes its fields in
# ---------------------------------------------------------------------------

ALL_THREE = ["read_email", "browse_web", "send_email"]


def _named(**subject) -> dict:
    """A credential, as far as this check reads one."""
    return {"credentialSubject": subject}


def _intent(action="sort", **more) -> dict:
    return {"action": action, "resource": "notes", **more}


@pytest.mark.parametrize(
    "credential",
    [
        _named(intent=_intent(ALL_THREE)),
        _named(intent=_intent(resource=["inbox", "outbound"])),
        _named(intent=_intent(target=["inbox", "outbound"])),
        _named(intent=_intent(), scope=ALL_THREE),
        _named(intent=_intent(), scope="read_email send_email"),
        _named(
            intent=_intent(),
            delegationChain=[{"parentCredential": _named(intent=_intent(ALL_THREE))}],
        ),
        [_named(intent=_intent(ALL_THREE)), _named(intent=_intent())],
    ],
    ids=["actions", "resources", "targets", "scopes", "scope text", "in a chain", "chain file"],
)
def test_every_form_is_read(credential):
    assert tri.analyze_credential(credential).lethal is True


@pytest.mark.parametrize(
    "credential, says",
    [
        (_named(intent=_intent({"any": ["send_email"]})), "its action is not a text"),
        (_named(intent=_intent(["read_email", 5])), "its action is not a text"),
        (_named(intent=_intent(resource=None)), "its resource is not a text"),
        (_named(intent=_intent(), scope={"web": True}), "its scope is not a text"),
        (_named(intent={"resource": "inbox"}), "names no action"),
        (_named(intent=_intent([], resource="")), "nothing to check"),
        (_named(), "nothing to check"),
        ({}, "its credentialSubject is not an object"),
        ([], "holds no grant"),
        (_named(intent=_intent(), delegationChain={}), "delegationChain is not a list"),
        (_named(intent=_intent(), delegationChain=[_intent()]), "carries no signed grant"),
        (_named(intent=_intent(), delegationChain=[{"parentCredential": _named()}]), "link 1"),
    ],
)
def test_what_cannot_be_read_in_full_gives_no_answer(
    credential, says, tmp_path, monkeypatch, capsys
):
    with pytest.raises(ValueError, match=re.escape(says)):
        tri.analyze_credential(credential)
    path = tmp_path / "grant.json"
    path.write_text(json.dumps(credential))
    for more in ([], ["--json"]):
        code, said = _run(monkeypatch, capsys, "trifecta", str(path), *more)
        assert code == 2
        assert says in said.err
        assert said.out == ""


def test_the_tools_of_a_job_card_are_read():
    lines = [
        {"action": "read_email"},
        {"action": "browse_web", "max": 5},
        {"action": "send_email", "ask": True},
    ]
    owner, agent = (generate_identity().did for _ in range(2))
    card = _corecall.call_secret(
        "job_rules",
        {
            "fn": "job.issue",
            "body": {"title": "Answer the mail", "endsIn": 3600, "lines": lines},
            "cardId": "1" * 16,
            "storeId": "st_" + "1" * 16,
            "nowIso": "2026-12-24T10:00:00Z",
            "ownerDid": owner,
            "agentDid": agent,
            "target": "crm",
        },
    )
    names = tri.capabilities_from_credential(_named(intent=card["intent"]))
    assert set(ALL_THREE) <= set(names)


# ---------------------------------------------------------------------------
# The command line: delegate, then trifecta
# ---------------------------------------------------------------------------


def _run(monkeypatch, capsys, *argv):
    monkeypatch.setattr("sys.argv", ["vouch", *argv])
    capsys.readouterr()
    try:
        code = cli_main()
    except SystemExit as e:
        code = e.code
    return code, capsys.readouterr()


def test_a_delegated_grant_is_read_by_the_command(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    for name in ("VOUCH_GRANT", "VOUCH_POLICY"):
        monkeypatch.delenv(name, raising=False)
    me, agent = generate_identity(), generate_identity()
    monkeypatch.setenv("VOUCH_KEY", me.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", me.did)

    def delegate(actions, out):
        argv = ["delegate", "--to", agent.did, "--action", actions, "--resource", "inbox"]
        code, said = _run(monkeypatch, capsys, *argv, "--no-post-quantum", "--out", out)
        assert code == 0, said.err

    delegate(",".join(ALL_THREE), "all.json")
    code, said = _run(monkeypatch, capsys, "trifecta", "all.json")
    assert code == 1
    assert "LETHAL TRIFECTA present" in said.out
    code, said = _run(monkeypatch, capsys, "trifecta", "all.json", "--json")
    assert code == 1
    assert json.loads(said.out)["contributing"]["exfiltration"] == ["send_email"]

    delegate("read_email,browse_web", "two.json")
    code, said = _run(monkeypatch, capsys, "trifecta", "two.json")
    assert code == 0
    assert "No lethal trifecta" in said.out
