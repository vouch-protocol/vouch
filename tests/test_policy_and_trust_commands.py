"""`vouch policy init --root` writes a policy that works as it is, and `vouch
trust` / `vouch untrust` change the policy that is used in this folder."""

import base64
import json
import os
import shlex
import stat
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import pytest

from _guard_kit import identity
from vouch import Signer, cli
from vouch.exceptions import PolicyError
from vouch.guard import Call, Guard
from vouch.keys import generate_identity
from vouch.keys.keyfile import encode_secret, from_key_pair, save
from vouch.policy import load_policy
from vouch.replay import MemoryNonceTracker

ISSUER = "did:web:partner.example"
ROOT = "did:web:yourcompany.com"
SOURCE = str(Path(__file__).resolve().parents[1])
posix = pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")


@pytest.fixture(autouse=True)
def here(tmp_path, monkeypatch):
    """An empty folder, and an empty home."""
    home, folder = tmp_path / "home", tmp_path / "server"
    home.mkdir()
    folder.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VOUCH_DIR", str(home / ".vouch"))
    monkeypatch.delenv("VOUCH_POLICY", raising=False)
    monkeypatch.chdir(folder)
    return folder


def run(capsys, *argv):
    capsys.readouterr()
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def write(path="vouch-policy.json", **trust):
    document = {
        "version": 1,
        "description": "ours",
        "target": "files",
        "trust": trust,
        "rules": [{"did": "*", "allow": [{"action": "read", "resource": "**"}]}],
    }
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(document, indent=4))
    return document


def read(path="vouch-policy.json"):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


# -- vouch policy init --------------------------------------------------------


def ask(policy, company, *, grant, call, target="files", action="read_file"):
    """Decide one call by an agent that holds ``grant`` from ``company``."""
    agent_did, agent = identity()
    held = company.sign({**grant, "target": target, "delegatee": agent_did}, valid_seconds=600)
    credential = agent.sign(
        {"action": action, "target": target, "resource": call}, parent_credential=held
    )
    guard = Guard(policy, replay_store=MemoryNonceTracker())
    return guard.check(credential, Call(action, call, target=target))


def test_root_alone_gives_a_policy_that_works_at_once(capsys):
    company_did, company = identity()
    code, out, _ = run(capsys, "policy", "init", "--root", company_did)
    assert code == 0 and "Wrote vouch-policy.json" in out
    assert f"anyone with a grant from {company_did}" in out
    assert "Start your server in this folder" in out
    assert run(capsys, "policy", "check")[0] == 0

    policy = load_policy()
    grant = {"action": "read_file", "resource": "reports"}
    assert ask(policy, company, grant=grant, call="reports/q3").allowed
    # The grant is the limit, whatever the policy's own rule says.
    with pytest.raises(ValueError):
        ask(policy, company, grant=grant, call="payroll/q3")
    # Someone else's grant opens nothing, and neither does no grant.
    assert not ask(policy, identity()[1], grant=grant, call="reports/q3").allowed
    did, loner = identity()
    alone = loner.sign({"action": "read_file", "target": "files", "resource": "reports/q3"})
    assert not Guard(policy).check(alone, Call("read_file", "reports/q3", target="files")).allowed


def test_the_one_line_policy_runs_an_mcp_server_as_it_is(capsys):
    pytest.importorskip("mcp")
    from vouch.guard.mcp import FastMCP

    company_did, company = identity()
    assert run(capsys, "policy", "init", "--root", company_did)[0] == 0
    server = FastMCP("files")  # its own name is the target

    @server.tool(resource=lambda args: args["path"])
    def read_file(path: str) -> str:
        return f"read {path}"

    agent_did, agent = identity()
    grant = company.sign(
        {"action": "read_file", "target": "files", "resource": "reports", "delegatee": agent_did},
        valid_seconds=600,
    )
    credential = agent.sign(
        {"action": "read_file", "target": "files", "resource": "reports/q3"},
        parent_credential=grant,
    )
    assert read_file(path="reports/q3", credential=json.dumps(credential)) == "read reports/q3"
    with pytest.raises(Exception, match="no credential"):
        read_file(path="reports/q3")


@pytest.mark.parametrize(
    "options,allow",
    [
        (["--action", "read,list"], [("read", "**"), ("list", "**")]),
        (["--action", "read", "--action", "list"], [("read", "**"), ("list", "**")]),
        (["--resource", "reports"], [("*", "reports/**")]),
        (["--resource", "reports/"], [("*", "reports/**")]),
        (["--resource", "reports/*.csv"], [("*", "reports/*.csv")]),
        (
            ["--action", "read", "--resource", "a", "--resource", "b/**"],
            [("read", "a/**"), ("read", "b/**")],
        ),
    ],
)
def test_action_and_resource_each_narrow_it_alone(capsys, options, allow):
    assert run(capsys, "policy", "init", "--root", "yourcompany.com", *options)[0] == 0
    document = read()
    assert document["trust"] == {"roots": [ROOT]}
    entries = document["rules"][0]["allow"]
    assert [(e["action"], e["resource"]) for e in entries] == allow
    assert all(e["target"] == "*" for e in entries) and "target" not in document
    load_policy()


def test_a_plain_resource_covers_what_a_grant_for_it_covers(capsys):
    company_did, company = identity()
    run(capsys, "policy", "init", "--root", company_did, "--resource", "reports")
    policy = load_policy()
    wide = {"action": "read_file", "resource": "reports"}
    assert ask(policy, company, grant=wide, call="reports").allowed
    assert ask(policy, company, grant=wide, call="reports/q3").allowed
    other = {"action": "read_file", "resource": "reports2"}
    assert not ask(policy, company, grant=other, call="reports2").allowed


def test_roots_are_read_as_vouch_trust_reads_them(capsys):
    code, out, _ = run(
        capsys, "policy", "init", "--root", "yourcompany.com", "--root", ROOT, "--root", ISSUER
    )
    assert code == 0 and read()["trust"]["roots"] == [ROOT, ISSUER]
    assert f"{ROOT} or {ISSUER}" in out


@pytest.mark.parametrize("bad", ["not a domain", "1.2.3.4", ""])
def test_a_root_that_is_neither_writes_nothing(capsys, bad):
    code, _, err = run(capsys, "policy", "init", "--root", bad)
    assert code == 1 and err.startswith("Error: ") and not os.path.exists("vouch-policy.json")


def test_a_file_that_is_there_stays_and_the_command_to_use_is_named(capsys):
    write(roots=[ISSUER])
    before = read()
    code, _, err = run(capsys, "policy", "init", "--root", "yourcompany.com")
    assert code == 1 and "vouch trust yourcompany.com\n" in err
    assert read() == before
    assert run(capsys, "policy", "init", "--root", "yourcompany.com", "--force")[0] == 0
    assert read()["trust"]["roots"] == [ROOT]


def test_the_next_step_names_the_file_when_the_server_would_not_find_it(capsys, here, monkeypatch):
    _, out, _ = run(capsys, "policy", "init", "conf.json", "--root", "yourcompany.com")
    assert f"VOUCH_POLICY={here / 'conf.json'}" in out
    monkeypatch.setenv("VOUCH_POLICY", "conf.json")
    _, out, _ = run(capsys, "policy", "init", "--root", "yourcompany.com")
    assert f"VOUCH_POLICY={here / 'vouch-policy.json'}" in out


def test_without_a_root_the_next_step_makes_the_same_file(capsys):
    code, out, _ = run(capsys, "policy", "init")
    assert code == 0 and "vouch trust yourcompany.com\n" in out
    with pytest.raises(PolicyError):
        Guard(load_policy())  # it trusts nobody
    out = run(capsys, "policy", "check")[1]
    assert "trusts nobody yet, so a server does not start" in out
    assert "vouch trust yourcompany.com\n" in out
    assert run(capsys, "trust", "yourcompany.com")[0] == 0
    Guard(load_policy())
    two_steps = read()
    assert run(capsys, "policy", "init", "--root", "yourcompany.com", "--force")[0] == 0
    assert read() == two_steps
    assert "trusts nobody" not in run(capsys, "policy", "check")[1]


@pytest.mark.parametrize("name", ["vouch-policy.yaml", "vouch-policy.yml"])
def test_a_yaml_policy_in_the_folder_counts_as_there(capsys, name):
    pytest.importorskip("yaml")
    assert run(capsys, "policy", "init", name, "--root", ISSUER)[0] == 0
    code, _, err = run(capsys, "policy", "init", "--root", "yourcompany.com")
    assert code == 1 and f"Error: {name} already exists" in err
    assert "vouch trust yourcompany.com\n" in err
    assert not os.path.exists("vouch-policy.json")
    _, out, _ = run(capsys, "policy", "init", "--root", "yourcompany.com", "--force")
    assert f"{name} is still here, but is not read any more" in out
    assert load_policy().trust.roots == (ROOT,)


@pytest.mark.parametrize("name", ["s.yaml", "s.json"])
def test_the_file_it_writes_is_one_vouch_trust_can_change(capsys, name):
    pytest.importorskip("yaml")
    run(capsys, "policy", "init", name, "--root", ISSUER, "--action", "read,list")
    before = open(name, encoding="utf-8").read()
    assert run(capsys, "trust", "yourcompany.com", "--policy", name)[0] == 0
    assert load_policy(name).trust.roots == (ISSUER, ROOT)
    assert run(capsys, "untrust", ROOT, "--policy", name)[0] == 0
    assert open(name, encoding="utf-8").read() == before


@pytest.mark.parametrize("option", ["--action", "--resource"])
@pytest.mark.parametrize("value", ["", " ", "read,"])
def test_an_empty_limit_is_an_error_not_no_limit(capsys, option, value):
    if option == "--resource" and value == "read,":
        pytest.skip("a resource is not a list")
    code, _, err = run(capsys, "policy", "init", "--root", ROOT, option, value)
    assert code == 1 and f"{option} is empty" in err and not os.path.exists("vouch-policy.json")


def test_a_slash_as_the_resource_means_every_path(capsys):
    assert run(capsys, "policy", "init", "--root", ROOT, "--resource", "/")[0] == 0
    assert read()["rules"][0]["allow"][0]["resource"] == "/**"
    load_policy()


def test_the_option_to_name_the_file_is_given_whenever_it_is_needed(capsys, monkeypatch):
    write("other.json", roots=[ISSUER])
    monkeypatch.setenv("VOUCH_POLICY", "other.json")
    _, out, _ = run(capsys, "policy", "init")
    assert "vouch trust yourcompany.com --policy vouch-policy.json" in out
    _, _, err = run(capsys, "policy", "init", "--root", "yourcompany.com")
    assert "vouch trust yourcompany.com --policy vouch-policy.json" in err
    assert "--policy vouch-policy.json" in run(capsys, "policy", "check", "vouch-policy.json")[1]
    _, _, err = run(capsys, "policy", "init", "other.json", "--root", "yourcompany.com")
    assert "vouch trust yourcompany.com\n" in err


def test_a_folder_that_is_not_there_is_made_and_an_error_is_one_line(capsys, here):
    assert run(capsys, "policy", "init", "conf/deep/p.json", "--root", ROOT)[0] == 0
    load_policy("conf/deep/p.json")
    (here / "plain").write_text("x")
    code, _, err = run(capsys, "policy", "init", "plain/p.json", "--root", ROOT)
    assert code == 1 and err.startswith("Error: cannot write plain/p.json: ")
    code, _, err = run(capsys, "policy", "init", "conf", "--root", ROOT, "--force")
    assert code == 1 and err.startswith("Error: cannot write conf: ")


def test_your_own_policy_is_not_offered_to_a_server(capsys):
    personal = os.path.join(os.environ["VOUCH_DIR"], "policy.json")
    code, out, _ = run(capsys, "policy", "init", personal, "--root", ROOT)
    assert code == 0 and "a server does not" in out and "Start your server" not in out


@posix
def test_a_file_that_is_replaced_is_no_longer_open_to_others(capsys):
    write(roots=[ISSUER])
    os.chmod("vouch-policy.json", 0o666)
    assert run(capsys, "policy", "init", "--root", ROOT, "--force")[0] == 0
    assert stat.S_IMODE(os.stat("vouch-policy.json").st_mode) == 0o644
    load_policy()


def test_a_web_address_and_spaces_are_read_as_the_domain(capsys):
    assert run(capsys, "policy", "init", "--root", " https://yourcompany.com/ ")[0] == 0
    assert run(capsys, "trust", "HTTPS://partner.example")[0] == 0
    assert read()["trust"]["roots"] == [ROOT, ISSUER]
    assert run(capsys, "untrust", "partner.example ")[0] == 0
    for bad in ("http://yourcompany.com", "https://yourcompany.com/agents", "https://", ""):
        assert run(capsys, "trust", bad)[0] == 1
    assert read()["trust"]["roots"] == [ROOT]


# -- vouch trust, vouch untrust -------------------------------------------------


def test_trust_changes_the_policy_used_in_this_folder_and_keeps_the_rest(capsys):
    document = write(roots=[ISSUER])
    code, out, _ = run(capsys, "trust", "yourcompany.com")
    assert code == 0 and "Saved in vouch-policy.json" in out and "when it starts again" in out
    document["trust"]["roots"].append(ROOT)
    assert read() == document
    with open("vouch-policy.json", encoding="utf-8") as handle:
        assert handle.read() == json.dumps(document, indent=4)
    assert not os.path.exists(os.path.join(os.environ["VOUCH_DIR"], "policy.json"))
    assert run(capsys, "trust", ROOT)[1].startswith("Already trusted")
    assert run(capsys, "trust")[1].splitlines()[1:] == [f"   {ISSUER}", f"   {ROOT}"]
    assert run(capsys, "untrust", ISSUER)[0] == 0
    assert read()["trust"]["roots"] == [ROOT]


def test_the_order_is_policy_then_the_variable_then_this_folder_then_your_own(capsys, monkeypatch):
    for name in ("given.json", "named.json", "vouch-policy.json"):
        write(name, roots=[ISSUER])
    monkeypatch.setenv("VOUCH_POLICY", "named.json")

    def holds():
        names = ("given.json", "named.json", "vouch-policy.json")
        return [n for n in names if ROOT in read(n)["trust"]["roots"]]

    run(capsys, "trust", "yourcompany.com", "--policy", "given.json")
    assert holds() == ["given.json"]
    run(capsys, "trust", "yourcompany.com")
    assert holds() == ["given.json", "named.json"]
    monkeypatch.delenv("VOUCH_POLICY")
    run(capsys, "trust", "yourcompany.com")
    assert holds() == ["given.json", "named.json", "vouch-policy.json"]
    os.unlink("vouch-policy.json")
    code, out, _ = run(capsys, "trust", "yourcompany.com")
    personal = os.path.join(os.environ["VOUCH_DIR"], "policy.json")
    assert code == 0 and f"Saved in {personal}" in out
    assert "vouch policy init --root yourcompany.com" in out
    assert read(personal)["trust"]["roots"] == [ROOT]


def test_a_named_file_that_is_not_there_is_an_error_with_the_command(capsys, monkeypatch):
    code, _, err = run(capsys, "trust", "yourcompany.com", "--policy", "no.json")
    assert code == 1 and "vouch policy init no.json --root yourcompany.com" in err
    monkeypatch.setenv("VOUCH_POLICY", "no.json")
    code, _, err = run(capsys, "trust", "yourcompany.com")
    assert code == 1 and "VOUCH_POLICY names it" in err
    assert not os.path.exists("no.json") and not os.path.exists(os.environ["VOUCH_DIR"])


@pytest.mark.parametrize(
    "trust,who",
    [
        ({"issuers": [ISSUER]}, ISSUER),
        ({"keys": {ISSUER: None}}, ISSUER),
        ({"allowAnyIssuer": True}, "any other caller"),
    ],
)
def test_the_first_and_the_last_root_ask_when_others_are_listed(capsys, trust, who):
    if "keys" in trust:
        trust = {"keys": {ISSUER: identity("partner.example")[1].get_public_key_multikey()}}
    write(**trust)
    before = read()
    code, out, _ = run(capsys, "trust", "yourcompany.com")
    assert code == 1 and who in out and "would then need a grant" in out
    assert "To go ahead: vouch trust yourcompany.com --yes" in out
    assert read() == before
    assert run(capsys, "trust", "yourcompany.com", "--yes")[0] == 0
    assert who in run(capsys, "policy", "check")[1]
    # A second root changes nothing for the others, so it does not ask.
    assert run(capsys, "trust", "did:web:second.example")[0] == 0
    assert run(capsys, "untrust", "did:web:second.example")[0] == 0

    code, out, _ = run(capsys, "untrust", "yourcompany.com", "--policy", "vouch-policy.json")
    assert code == 1 and who in out and "on their own" in out
    assert "vouch untrust yourcompany.com --policy vouch-policy.json --yes" in out
    assert run(capsys, "untrust", "yourcompany.com", "--yes")[0] == 0
    assert read()["trust"] == before["trust"]
    assert who not in run(capsys, "policy", "check")[1]


def test_what_it_says_about_the_others_is_what_the_guard_does(capsys):
    did, partner = identity()
    company_did, _ = identity()
    write(issuers=[did])

    def allowed():
        credential = partner.sign({"action": "read", "target": "files", "resource": "a"})
        guard = Guard(load_policy(), replay_store=MemoryNonceTracker())
        return guard.check(credential, Call("read", "a")).allowed

    assert allowed() is True
    run(capsys, "trust", company_did, "--yes")
    assert allowed() is False
    run(capsys, "untrust", company_did, "--yes")
    assert allowed() is True


def test_an_issuer_that_becomes_a_root_is_not_affected(capsys):
    write(issuers=[ROOT])
    assert run(capsys, "trust", "yourcompany.com")[0] == 0


def test_the_last_one_a_server_trusts_is_not_removed(capsys):
    write(roots=[ROOT])
    before = read()
    code, _, err = run(capsys, "untrust", "yourcompany.com", "--yes")
    assert code == 1 and "Trust the new one first, or stop the server" in err
    assert read() == before
    # Your own policy may become empty.
    os.unlink("vouch-policy.json")
    run(capsys, "trust", "yourcompany.com")
    assert run(capsys, "untrust", "yourcompany.com")[0] == 0


def test_a_change_that_would_not_load_is_not_written(capsys):
    document = write(issuers=[ISSUER], roots=[ROOT])
    document["checks"] = {"chain": "required"}
    with open("vouch-policy.json", "w", encoding="utf-8") as handle:
        json.dump(document, handle)
    before = read()
    code, _, err = run(capsys, "untrust", "yourcompany.com", "--yes")
    assert code == 1 and "a chain is required" in err
    assert read() == before


@pytest.mark.parametrize(
    "text", ['{"version": 1, "trust": {"isuers": []}}', "{", '{"version": 1, "version": 1}', "[]"]
)
def test_a_policy_that_does_not_load_is_left_as_it_is(capsys, text):
    with open("vouch-policy.json", "w", encoding="utf-8") as handle:
        handle.write(text)
    code, _, err = run(capsys, "trust", "yourcompany.com", "--yes")
    assert code == 1 and err.startswith("Error: ") and "Traceback" not in err
    with open("vouch-policy.json", encoding="utf-8") as handle:
        assert handle.read() == text


def test_to_stop_trusting_one_takes_it_out_everywhere(capsys):
    did, partner = identity()
    multikey = partner.get_public_key_multikey()
    write(issuers=[did], keys={did: multikey}, roots=[did, ROOT])
    assert run(capsys, "untrust", did)[0] == 0
    assert read()["trust"] == {"roots": [ROOT]}

    # It is not in trust.roots here, and could still call on its own.
    write(issuers=[did, ISSUER])
    credential = partner.sign({"action": "read", "target": "files", "resource": "a"})
    call = Call("read", "a")
    assert Guard(load_policy(), replay_store=MemoryNonceTracker()).check(credential, call).allowed
    assert run(capsys, "untrust", did)[0] == 0
    assert not Guard(load_policy(), replay_store=MemoryNonceTracker()).check(credential, call)
    code, out, _ = run(capsys, "untrust", did)
    assert code == 1 and "was not trusted" in out


def test_to_stop_trusting_one_says_when_anyone_may_still_call(capsys):
    write(issuers=[ISSUER], allowAnyIssuer=True)
    code, out, _ = run(capsys, "untrust", ISSUER)
    assert code == 0 and "It may still call, as anyone may: trust.allowAnyIssuer is on" in out


# -- the rest of the file stays as it was written ----------------------------------

OLD, NEW = ISSUER, ROOT
JSON_RULES = '"target": "t", "rules": [{"did": "*", "allow": [{"action": "a", "resource": "**"}]}]'
YAML_RULES = 'target: t\nrules:\n  - did: "*"\n    allow:\n      - {action: a, resource: "**"}\n'
B = "did:web:b.example"


@pytest.mark.parametrize(
    "text,added,removed",
    [
        # Lines that appear, and lines that go. None: the whole line changes.
        (f'{{"version": 1, {JSON_RULES}}}', None, None),
        (f'{{"version": 1, "trust": null, {JSON_RULES}}}', None, None),
        (f'{{"version": 1, "trust": {{ }}, {JSON_RULES}}}', None, None),
        (f'{{"version":1,"trust":{{"roots":[ ],"issuers":["{B}"]}},{JSON_RULES}}}', None, None),
        (
            f'{{\n\t"version": 1,\n\t"trust": {{\n\t\t"roots": [\n\t\t\t"{OLD}",\n\t\t\t"{B}"\n'
            f'\t\t]\n\t}},\n\t"description": "] , }}",\n\t{JSON_RULES}\n}}\n',
            [f'\t\t\t"{B}",', f'\t\t\t"{NEW}"'],
            [f'\t\t\t"{OLD}",'],
        ),
        (f"# ours\nversion: 1\n{YAML_RULES}", ["trust:", "  roots:", f"    - {NEW}"], None),
        (f"version: 1\ntrust:  # who\n{YAML_RULES}", ["  roots:", f"    - {NEW}"], None),
        (
            f"version: 1\ntrust:\n  # ours\n  roots:\n  - {OLD}\n  - {B} # second\n\n# what\n"
            + YAML_RULES,
            [f"  - {NEW}"],
            [f"  - {OLD}"],
        ),
        (
            f"version: 1\ntrust:\n    issuers:\n        - '{OLD}'\n        - {B}\n{YAML_RULES}",
            ["    roots:", f"      - {NEW}"],
            [f"        - '{OLD}'"],
        ),
        (
            f'version: 1\ntrust:\n  roots: [{OLD}, "{B}"]  # both\n{YAML_RULES}',
            [f'  roots: [{OLD}, "{B}", {NEW}]  # both'],
            [f'  roots: [{OLD}, "{B}"]  # both'],
        ),
        (
            f"version: 1\ntrust:\n  issuers:\n    - {OLD}\n  roots:\n    - {OLD}\n    - {B}\n"
            + YAML_RULES,
            [f"    - {NEW}"],
            ["  issuers:", f"    - {OLD}", f"    - {OLD}"],
        ),
    ],
)
@pytest.mark.parametrize("newline", ["\n", "\r\n"])
def test_only_the_lines_about_it_change(capsys, text, added, removed, newline):
    name = "p.json" if text.startswith("{") else "p.yaml"
    if name == "p.yaml":
        pytest.importorskip("yaml")

    def after(*argv):
        with open(name, "w", encoding="utf-8", newline="") as handle:
            handle.write(text.replace("\n", newline))
        held = load_policy(name).trust
        code, out, err = run(capsys, *argv, "--policy", name, "--yes")
        with open(name, encoding="utf-8", newline="") as handle:
            new = handle.read()
        assert "\n" not in new.replace(newline, "")
        return code, held, load_policy(name).trust, new.replace(newline, "\n")

    old_lines = text.split("\n")
    code, held, now, new = after("trust", NEW)
    assert code == 0 and now.roots == (*held.roots, NEW) and now.issuers == held.issuers
    if added is not None:
        fresh = [line for line in new.split("\n") if line not in old_lines]
        assert sorted(fresh) == sorted(added)
        assert len(new.split("\n")) - len(old_lines) in (len(added), len(added) - 1)
    if OLD not in text:
        return
    code, held, now, new = after("untrust", OLD)
    assert code == 0 and OLD not in (*now.roots, *now.issuers) and B in (*now.roots, *now.issuers)
    gone = list(old_lines)
    for line in new.split("\n"):
        if line in gone:
            gone.remove(line)
    assert sorted(gone) == sorted(removed)


def test_any_layout_of_the_same_document_changes_the_same_way(capsys):
    import random

    chance = random.Random(44)

    def put(value):
        def gap():
            return "".join(chance.choice(" \t\r\n") for _ in range(chance.randrange(3)))

        if isinstance(value, dict):
            inner = ",".join(
                f"{gap()}{json.dumps(k, ensure_ascii=chance.random() < 0.5)}{gap()}:{gap()}{put(v)}{gap()}"
                for k, v in value.items()
            )
            return "{" + (inner or gap()) + "}"
        if isinstance(value, list):
            return "[" + (",".join(f"{gap()}{put(v)}{gap()}" for v in value) or gap()) + "]"
        return json.dumps(value, ensure_ascii=chance.random() < 0.5)

    key = identity("partner.example")[1].get_public_key_multikey()
    for _ in range(150):
        trust = {
            "issuers": [B, ISSUER][: chance.randrange(3)],
            "roots": [ISSUER, B][chance.randrange(3) :],
        }
        if chance.random() < 0.3:
            trust["keys"] = {ISSUER: key}
        parts = [
            ("version", 1),
            ("target", 'a "quoted" {[,:]} \u2028 t\u00e9xt\\'),
            ("trust", trust),
            ("rules", [{"did": "*", "allow": [{"action": "a", "resource": "**"}]}]),
        ]
        chance.shuffle(parts)
        with open("p.json", "w", encoding="utf-8", newline="") as handle:
            handle.write(put(dict(parts)))
        assert run(capsys, "trust", ROOT, "--policy", "p.json", "--yes")[0] == 0
        assert read("p.json") == {
            **dict(parts),
            "trust": {**trust, "roots": [*trust["roots"], ROOT]},
        }
        run(capsys, "untrust", ISSUER, "--policy", "p.json", "--yes")
        now = read("p.json")
        assert ISSUER not in json.dumps(now) and now["target"] == dict(parts)["target"]
        assert ROOT in now["trust"]["roots"]


def test_yaml_it_cannot_follow_is_left_alone(capsys):
    pytest.importorskip("yaml")
    text = f"version: 1\ntrust: {{roots: [{ISSUER}]}}\n{YAML_RULES}"
    with open("vouch-policy.yaml", "w", encoding="utf-8") as handle:
        handle.write(text)
    code, _, err = run(capsys, "trust", "yourcompany.com")
    assert code == 1 and f"Add {ROOT} to trust.roots yourself" in err
    with open("vouch-policy.yaml", encoding="utf-8") as handle:
        assert handle.read() == text


@posix
def test_commands_at_the_same_time_lose_nothing(here):
    import subprocess
    import sys

    write(roots=[ISSUER])
    # What a killed command left behind is cleared away, and nothing else is.
    left = here / "vouch-policy.json.0123456789abcdef.tmp"
    left.write_text("half")
    os.utime(left, (time.time() - 120, time.time() - 120))  # old: a young one may be at work
    (here / "vouch-policy.json.keep.tmp").write_text("mine")
    code = "import sys; from vouch.cli import main; sys.exit(main(sys.argv[1:]))"
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)}
    names = [f"did:web:c{i}.example" for i in range(8)]
    running = [
        subprocess.Popen([sys.executable, "-c", code, "trust", n], env=env, stdout=subprocess.PIPE)
        for n in names
    ]
    assert [p.communicate()[1] or p.returncode for p in running] == [0] * len(names)
    assert sorted(read()["trust"]["roots"]) == sorted([ISSUER, *names])
    assert sorted(os.listdir(here)) == ["vouch-policy.json", "vouch-policy.json.keep.tmp"]


# -- how the file is replaced -----------------------------------------------------


@posix
def test_the_permissions_and_a_link_stay(capsys, here):
    (here / "real").mkdir()
    write("real/policy.json", roots=[ISSUER])
    os.chmod("real/policy.json", 0o640)
    os.symlink("real/policy.json", "vouch-policy.json")
    assert run(capsys, "trust", "yourcompany.com")[0] == 0
    assert os.path.islink("vouch-policy.json")
    assert stat.S_IMODE(os.stat("real/policy.json").st_mode) == 0o640
    assert read("real/policy.json")["trust"]["roots"] == [ISSUER, ROOT]
    assert os.listdir("real") == ["policy.json"]


@posix
def test_a_file_whose_owner_cannot_be_kept_is_not_written(capsys, monkeypatch):
    from vouch.policy import _edit

    write(roots=[ISSUER])
    before = read()
    real = os.stat

    def other_owner(path, *args, **kwargs):
        st = list(real(path, *args, **kwargs))
        st[4] += 1
        return os.stat_result(st)

    def refuse(fd, uid, gid):
        raise PermissionError(1, "Operation not permitted")

    with monkeypatch.context() as patch:
        patch.setattr(_edit.os, "stat", other_owner)
        patch.setattr(_edit.os, "fchown", refuse)
        with pytest.raises(PolicyError, match="Run the command as the file's owner"):
            _edit.change_root("yourcompany.com", add=True)
    assert read() == before


@posix
def test_a_write_that_fails_leaves_the_old_file_and_nothing_else(capsys, here, monkeypatch):
    from vouch.policy import _edit

    write(roots=[ISSUER])
    before = read()

    def full(*_):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(_edit.os, "replace", full)
    code, _, err = run(capsys, "trust", "yourcompany.com")
    assert code == 1 and "No space left" in err
    assert read() == before and os.listdir(here) == ["vouch-policy.json"]


# -- a server with no name --------------------------------------------------------


def test_an_adapter_with_no_target_says_so_when_it_is_built(capsys):
    from vouch.guard.function import require
    from vouch.guard.hasura import HasuraWebhook

    run(capsys, "policy", "init", "--root", "yourcompany.com")
    guard = Guard(load_policy())
    line = r'"target": "billing-api" \(the name of your service\) to vouch-policy.json'
    with pytest.raises(PolicyError, match=line):
        require(guard)
    with pytest.raises(PolicyError, match=line):
        HasuraWebhook(guard, resource="https://api.example/graphql")
    with pytest.raises(PolicyError, match=r"\(the name of your service\) to it$"):
        anything = {"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}
        trust = {"roots": ["did:web:yourcompany.com"]}
        require(Guard({"version": 1, "trust": trust, "rules": [anything]}))
    run(capsys, "policy", "init", "--root", "yourcompany.com", "--target", "billing-api", "--force")
    require(Guard(load_policy()))


def test_a_route_guard_with_no_target_says_so_when_it_is_built(capsys):
    pytest.importorskip("fastapi")
    from vouch.guard.fastapi import RouteGuard

    run(capsys, "policy", "init", "--root", "yourcompany.com")
    with pytest.raises(PolicyError, match="the name of your service"):
        RouteGuard(Guard(load_policy()))


def test_a_route_guard_finds_the_policy_by_itself(capsys):
    pytest.importorskip("fastapi")
    from vouch.guard.fastapi import RouteGuard
    from vouch.guard.hasura import HasuraWebhook

    with pytest.raises(PolicyError, match="no policy file"):
        RouteGuard()
    run(capsys, "policy", "init", "--root", "yourcompany.com", "--target", "billing-api")
    assert RouteGuard().guard.policy.target == "billing-api"
    webhook = HasuraWebhook(resource="https://api.example/v1/graphql")
    assert webhook.guard.policy.target == "billing-api"
    assert Guard().policy.trust.roots == ("did:web:yourcompany.com",)


def test_a_direct_check_with_no_target_says_so(capsys):
    did, signer = identity()
    run(capsys, "policy", "init", "--root", did)
    credential = signer.sign({"action": "read", "target": "x", "resource": "a"})
    decision = Guard(load_policy()).check(credential, Call("read", "a"))
    assert not decision.allowed
    assert decision.detail == "the policy has no target, the name callers sign for"


def test_the_no_policy_message_names_the_command():
    with pytest.raises(PolicyError, match="vouch policy init --root yourcompany.com"):
        load_policy()


# -- what people type ---------------------------------------------------------


def test_a_domain_in_any_letter_case_is_the_one_the_policy_file_reads(capsys):
    """Every command reads a root the way the policy file does."""
    _code, out, _ = run(capsys, "trust", "YourCompany.com")
    assert f"Trusted: {ROOT}" in out
    assert load_policy(os.path.join(os.environ["VOUCH_DIR"], "policy.json")).trust.roots == (ROOT,)
    code, out, _ = run(capsys, "untrust", "YOURCOMPANY.com")
    assert code == 0 and f"No longer trusted: {ROOT}" in out
    code, _, _ = run(capsys, "policy", "init", "--root", "YourCompany.com")
    assert code == 0 and read()["trust"]["roots"] == [ROOT]


def test_a_root_written_in_capitals_can_be_taken_out(capsys):
    write(roots=["did:web:YourCompany.com", ISSUER])
    code, _, _ = run(capsys, "untrust", "yourcompany.com", "--yes")
    assert code == 0 and read()["trust"]["roots"] == [ISSUER]


def test_a_copied_key_id_is_read_as_its_did_and_half_a_key_is_refused(capsys):
    did, _ = identity()
    code, out, _ = run(capsys, "trust", f"{did}#{did[len('did:key:') :]}")
    assert code == 0 and f"Trusted: {did}\n" in out and f"--root {did}\n" in out
    for bad in ("did:key:zzz", did[:-4], "acme"):
        for argv in (["trust", bad], ["policy", "init", "--root", bad]):
            code, _, err = run(capsys, *argv)
            assert code == 1 and err.startswith("Error: "), bad
    assert not os.path.exists("vouch-policy.json")


@pytest.mark.parametrize(
    "resource,instead",
    [
        ("reports/**", "reports"),
        ("reports/*", "reports"),
        ("./reports", "reports"),
        ("../x", ""),
        ("a/../b", "b"),
        ("reports/../../x", ""),
        ("https://a.example/x/../y", ""),
        ("*", "reports"),
        ("", "reports"),
        ("  ", "reports"),
    ],
)
def test_a_grant_that_would_cover_nothing_is_not_made(capsys, monkeypatch, resource, instead):
    monkeypatch.setenv("VOUCH_KEY", "ephemeral")
    did, _ = identity()
    code, out, err = run(
        capsys, "delegate", "--to", did, "--action", "read", "--resource", resource
    )
    assert code == 1 and out == ""
    assert f"--resource {instead}" in err if instead else "--resource" not in err


def test_a_grant_with_a_star_in_its_action_is_not_made(capsys, monkeypatch):
    monkeypatch.setenv("VOUCH_KEY", "ephemeral")
    did, _ = identity()
    code, _, err = run(capsys, "delegate", "--to", did, "--action", "read*", "--resource", "r")
    assert code == 1 and "--action read,write" in err
    code, out, _ = run(capsys, "delegate", "--to", did, "--action", "read", "--resource", " r ")
    assert code == 0 and json.loads(out)["credentialSubject"]["intent"]["resource"] == "r"


def test_two_grants_that_are_not_one_chain_are_named_as_that(capsys, monkeypatch):
    company, signer = identity()
    agent, _ = identity()
    grant = {"action": "read", "target": "files", "resource": "reports", "delegatee": agent}
    with open("two.json", "w", encoding="utf-8") as handle:
        json.dump([signer.sign(grant), signer.sign(grant)], handle)
    code, out, err = run(capsys, "verify", "two.json", "--trust", company)
    assert code == 1 and "was not made under the one before it" in out + err


def test_an_empty_target_is_an_error_and_spaces_do_not_count(capsys):
    code, _, err = run(capsys, "policy", "init", "--root", "a.com", "--target", "")
    assert code == 1 and "--target is empty" in err and not os.path.exists("vouch-policy.json")
    run(capsys, "policy", "init", "--root", "a.com", "--target", " files ")
    assert read()["target"] == "files"


def test_a_second_policy_in_the_folder_is_not_written_unasked(capsys):
    run(capsys, "policy", "init", "vouch-policy.yaml", "--root", "a.com")
    code, _, err = run(capsys, "policy", "init", "vouch-policy.json", "--root", "b.com")
    assert code == 1 and "vouch-policy.yaml already exists" in err
    code, out, _ = run(capsys, "policy", "init", "vouch-policy.json", "--root", "b.com", "--force")
    assert code == 0 and "vouch-policy.yaml is still here, but is not read any more" in out
    os.remove("vouch-policy.yaml")
    code, out, _ = run(capsys, "policy", "init", "vouch-policy.yaml", "--root", "c.com", "--force")
    assert code == 0 and "vouch-policy.json is still here, and is read in place of it" in out
    assert load_policy().trust.roots == ("did:web:b.com",)


def test_the_last_line_is_the_next_command(capsys):
    _, out, _ = run(capsys, "policy", "init", "--root", "yourcompany.com")
    assert out.rstrip().splitlines()[-1].strip().startswith("vouch delegate --to ")


# -- vouch policy init --signer -----------------------------------------------


@pytest.fixture
def no_identity(tmp_path, monkeypatch):
    """No saved identity, and none of the real ones in reach."""
    from vouch.keys import KeyManager

    directory, real = str(tmp_path / "keys"), KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=directory: real(self, directory)
    )
    for name in ("VOUCH_KEY", "VOUCH_DID", "VOUCH_KEY_PASSPHRASE"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def me(capsys, no_identity):
    code, _, err = run(capsys, "init", "--yes")
    assert code == 0, err
    return run(capsys, "whoami")[1].strip()


def test_signer_writes_the_rule_for_the_identity_of_this_machine(capsys, me):
    from vouch.policy import check_signer

    code, out, err = run(capsys, "policy", "init", "--signer", "--action", "read,send_email")
    assert code == 0, err
    assert f"{me} may sign: read, send_email" in out and "vouch sidecar" in out
    policy = load_policy()
    check_signer(policy, me)
    assert [rule["did"] for rule in read()["rules"]] == [me] and "trust" not in read()
    with pytest.raises(PolicyError, match="has no rules for its own DID"):
        check_signer(policy, identity()[0])
    code, out, _ = run(capsys, "policy", "check")
    assert code == 0 and f"it says what {me} may sign" in out


def test_signer_beside_a_policy_adds_to_it(capsys, me):
    """Run again with another action, it allows that one too, and leaves the
    rest of the file as it was."""
    document = write(roots=[ROOT])

    def entry(action, resource="**"):
        return {"action": action, "resource": resource, "target": "*"}

    code, out, err = run(capsys, "policy", "init", "--signer", "--action", "read")
    assert code == 0, err
    assert "Added to vouch-policy.json" in out and f"{me} may sign: read" in out
    assert read() == {
        **document,
        "rules": [*document.get("rules", []), {"did": me, "allow": [entry("read")]}],
    }
    argv = ["policy", "init", "--signer", "--action", "read,pay", "--resource", "a"]
    assert run(capsys, *argv)[0] == 0
    assert read()["rules"][-1]["allow"] == [
        entry("read"),
        entry("read", "a/**"),
        entry("pay", "a/**"),
    ]
    before = open("vouch-policy.json").read()
    code, out, _ = run(capsys, *argv)
    assert code == 0 and "says so already" in out and open("vouch-policy.json").read() == before


def client_lines(out):
    """The command it prints for each client, as the shell would split it."""
    lines = {}
    for line in out.splitlines():
        label, _, command = line.strip().partition(": ")
        if label.startswith("Add it to "):
            lines[label[len("Add it to ") :]] = shlex.split(command)
    return lines


def _vouch_here(monkeypatch, folder):
    """A vouch program in ``folder``, as the one this Python came with."""
    folder.mkdir(parents=True, exist_ok=True)
    program = folder / "vouch"
    program.write_text("#!/bin/sh\n")
    program.chmod(0o755)
    monkeypatch.setattr(sys, "executable", str(folder / "python"))
    return str(program)


def test_signer_prints_the_line_for_each_client(capsys, me, monkeypatch, tmp_path):
    """One line to copy for Codex and one for Claude Code, on the first run and
    on every later one. Each names the program and the policy in full, because
    a client starts it from another folder."""
    program = _vouch_here(monkeypatch, tmp_path / "the venv" / "bin")
    argv = ["policy", "init", "--signer", "--action", "read", "--did", me]
    kept = ["--env", f"VOUCH_DIR={os.environ['VOUCH_DIR']}"]
    tail = ["--", program, "mcp-signer", "--policy", os.path.abspath("vouch-policy.json")]
    for _ in range(2):
        code, out, err = run(capsys, *argv)
        assert code == 0, err
        lines = client_lines(out)
        assert lines["Codex"] == ["codex", "mcp", "add", "vouch", *kept, *tail]
        assert lines["Claude Code"] == [
            *["claude", "mcp", "add", "vouch", "--scope", "user"],
            *kept,
            *tail,
        ]


def settings_in(command):
    """The --env settings of a printed line."""
    named = [command[i + 1] for i, word in enumerate(command) if word == "--env"]
    return dict(one.split("=", 1) for one in named)


def test_signer_lines_carry_the_grant_and_the_identity(capsys, me, monkeypatch, tmp_path):
    """A folder with a space, a grant in VOUCH_GRANT and several identities:
    the client gets the full path of each and the DID, and starts as it is."""
    folder = tmp_path / "my agent"
    folder.mkdir()
    monkeypatch.chdir(folder)
    (folder / "grant.json").write_text('{"a": 1}')
    monkeypatch.setenv("VOUCH_GRANT", "grant.json")
    argv = ["policy", "init", "--signer", "--action", "read"]
    codex = client_lines(run(capsys, *argv)[1])["Codex"]
    assert settings_in(codex)["VOUCH_GRANT"] == str(folder / "grant.json")
    assert codex[-1] == str(folder / "vouch-policy.json")
    # The shell leaves a ~ in quotes alone, and so does a client.
    monkeypatch.setenv("HOME", str(folder))
    monkeypatch.setenv("VOUCH_GRANT", "~/grant.json")
    codex = client_lines(run(capsys, *argv)[1])["Codex"]
    assert settings_in(codex)["VOUCH_GRANT"] == str(folder / "grant.json")
    # Never a line that leaves the grant out without a word.
    for unusable, why in (("gone.json", "gone.json"), ("", "empty"), ("{}", "takes the path")):
        monkeypatch.setenv("VOUCH_GRANT", unusable)
        code, out, err = run(capsys, *argv)
        assert code == 1 and client_lines(out) == {} and why in err
    # Nor one that adds a signer whose grant is over, or is for somebody else.
    for grant, why in (
        ({"validUntil": "2020-01-01T00:00:00Z"}, "ended at 2020-01-01T00:00:00Z"),
        ([{"validFrom": "2999-01-01T00:00:00Z"}], "starts at 2999-01-01T00:00:00Z"),
        (
            {"credentialSubject": {"intent": {"delegatee": "did:web:b.example"}}},
            "did:web:b.example",
        ),
    ):
        (folder / "grant.json").write_text(json.dumps(grant))
        monkeypatch.setenv("VOUCH_GRANT", "grant.json")
        code, out, err = run(capsys, *argv)
        assert code == 1 and client_lines(out) == {} and why in err
    monkeypatch.delenv("VOUCH_GRANT")
    assert "VOUCH_DID" not in settings_in(client_lines(run(capsys, *argv)[1])["Codex"])
    assert run(capsys, "init", "--domain", "second.example.com", "--yes")[0] == 0
    monkeypatch.delenv("VOUCH_DID", raising=False)
    for command in client_lines(run(capsys, *argv, "--did", me)[1]).values():
        assert settings_in(command)["VOUCH_DID"] == me


def test_signer_writes_nothing_when_the_key_cannot_be_read(capsys, me, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("VOUCH_KEY", '{"kty":"junk')
    argv = ["policy", "init", "--signer", "--action", "read", "--did", "did:web:b.example"]
    code, out, err = run(capsys, *argv)
    assert code == 1 and "VOUCH_KEY" in err and "junk" not in err
    assert not (tmp_path / "vouch-policy.json").exists()


def test_signer_lines_never_hold_a_secret(capsys, me, monkeypatch, tmp_path):
    """A key or a passphrase in the environment stays there: the command names
    the setting, and prints none of it."""
    from vouch.keys import generate_identity

    other = generate_identity()
    secret = other.private_key_jwk if isinstance(other.private_key_jwk, str) else None
    secret = secret or json.dumps(other.private_key_jwk)
    monkeypatch.setenv("VOUCH_KEY", secret)
    monkeypatch.setenv("VOUCH_DID", other.did)
    monkeypatch.setenv("VOUCH_KEY_PASSPHRASE", "correct horse")
    code, out, err = run(
        *[capsys, "policy", "init", "--signer", "--action", "read", "--did", other.did]
    )
    assert code == 0, err
    said = out + err
    assert "correct horse" not in said and json.loads(secret)["d"] not in said
    assert "The signer also needs VOUCH_KEY. These lines leave out a secret" in said
    for command in client_lines(out).values():
        named = settings_in(command)
        assert named["VOUCH_DID"] == other.did
        assert "VOUCH_KEY" not in named and "VOUCH_KEY_PASSPHRASE" not in named


def test_signer_says_that_a_locked_identity_needs_its_passphrase(capsys, no_identity):
    """Also when it was typed at `vouch init`, and this shell has not set it."""
    from vouch.keys import KeyManager, generate_identity

    mine = generate_identity()
    KeyManager().save_identity(mine, "correct horse")
    code, out, err = run(capsys, "policy", "init", "--signer", "--action", "read")
    assert code == 0, err
    assert "The signer also needs VOUCH_KEY_PASSPHRASE. These lines leave out a secret" in out


def test_signer_names_the_key_file_when_the_saved_identity_has_another_key(
    capsys, no_identity, monkeypatch, tmp_path
):
    """A domain that changed its key, with the earlier one still saved."""
    from vouch.keys import KeyManager, generate_identity
    from vouch.keys.keyfile import from_key_pair, save

    first, second = (generate_identity("agent.example.com") for _ in range(2))
    KeyManager().save_identity(first)
    for keys, there in ((second, True), (first, False)):
        file = tmp_path / f"{there}.json"
        save(str(file), from_key_pair(keys))
        monkeypatch.setenv("VOUCH_KEY", str(file))
        policy = str(tmp_path / f"{there}" / "vouch-policy.json")
        code, out, err = run(capsys, "policy", "init", "--signer", "--action", "read", policy)
        assert code == 0, err
        for command in client_lines(out).values():
            named = settings_in(command)
            assert named.get("VOUCH_KEY") == (str(file) if there else None)


def test_signer_with_a_cloud_key_is_the_sidecar(capsys, no_identity, monkeypatch):
    monkeypatch.setenv("VOUCH_KEY", "kms:aws:arn:aws:kms:eu-west-1:1:key/2")
    monkeypatch.setenv("VOUCH_DID", "did:web:agent.example.com")
    code, out, err = run(capsys, "policy", "init", "--signer", "--action", "read")
    assert code == 0, err
    assert "Start the sidecar, which alone signs with a cloud key: " in out
    assert " VOUCH_KEY=kms:aws:" in out and "vouch sidecar\n" in out and "mcp" not in out
    code, out, err = run(capsys, "policy", "init", "--signer", "--action", "read", "mine.yaml")
    assert code == 1 and "only vouch sidecar signs with" in err and not Path("mine.yaml").exists()
    assert run(capsys, "policy", "init", "--signer", "--action", "read", "signer-policy")[0] == 0


SIGN = ("policy", "init", "--signer", "--action", "read", "--force")


def _signs_as(command, extra):
    """The DID and the public key a signer started by a printed line has."""
    env = {
        k: v for k, v in os.environ.items() if not (k.startswith("VOUCH_") and k != "VOUCH_VAULT")
    }
    env.update({**extra, **settings_in(command), "PYTHONPATH": SOURCE})
    code = (
        "import json; from vouch.autosign import resolve_signer; s = resolve_signer(); "
        "print(s and json.dumps([s.did, s.get_public_key_multikey()]))"
    )
    done = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)
    return json.loads(done.stdout or "null")


@pytest.fixture
def two(tmp_path, monkeypatch):
    """A saved identity X, and the key file of another one, Y, in VOUCH_KEY."""
    from vouch.keys import KeyManager

    for name in ("VOUCH_KEY", "VOUCH_DID", "VOUCH_KEY_PASSPHRASE", "VOUCH_POLICY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / "vouch"))
    folder, real = str(tmp_path / "vouch" / "keys"), KeyManager.__init__
    monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=folder: real(self, folder))
    x, y = generate_identity("x.example.com"), generate_identity("y.example.com")
    KeyManager().save_identity(x)
    save(str(tmp_path / "y.json"), from_key_pair(y))
    monkeypatch.setenv("VOUCH_KEY", str(tmp_path / "y.json"))
    return x, y


def test_signer_lines_name_the_one_that_was_asked_for(capsys, two, monkeypatch, tmp_path):
    """Whatever this shell is set to, also in a client started from it."""
    x, y = two
    file = {"VOUCH_KEY": os.environ["VOUCH_KEY"]}
    for shell in (file, {**file, "VOUCH_DID": y.did}, {"VOUCH_KEY": "", "VOUCH_DID": x.did}):
        for name, value in shell.items():
            monkeypatch.setenv(name, value)
        for asked, want in (((), y if shell["VOUCH_KEY"] else x), (("--did", x.did), x)):
            code, out, err = run(capsys, *SIGN, *asked)
            assert code == 0, err
            command = client_lines(out)["Codex"]
            assert [_signs_as(command, e)[0] for e in ({}, shell)] == [want.did] * 2
    monkeypatch.setenv("VOUCH_KEY", str(tmp_path / "y.json"))
    # VOUCH_DID gives a key file another name; the sidecar takes only its own.
    monkeypatch.setenv("VOUCH_DID", "did:web:z.example.com")
    code, out, err = run(capsys, *SIGN)
    assert code == 0 and "vouch mcp-signer" in out and "vouch sidecar" not in out
    monkeypatch.setenv("VOUCH_DID", y.did)
    assert "Or the sidecar: " in run(capsys, *SIGN)[1]


def test_what_a_key_file_says_counts_more_than_vouch_did(capsys, two, monkeypatch):
    """Y's own key file is Y's key, whatever name this shell has set."""
    x, y = two
    shell = {"VOUCH_KEY": os.environ["VOUCH_KEY"], "VOUCH_DID": x.did}
    monkeypatch.setenv("VOUCH_DID", x.did)
    for asked, want in (((), x), (("--did", x.did), x), (("--did", y.did), y)):
        code, out, err = run(capsys, *SIGN, *asked)
        assert code == 0, err
        key = Signer.from_keypair(want).get_public_key_multikey()
        for extra in ({}, shell):
            assert _signs_as(client_lines(out)["Codex"], extra) == [want.did, key]


def _shut(home, how):
    """A saved identity that cannot be read. Returns how to undo it, and what
    names it."""
    folder = home / "keys"
    (file,) = folder.glob("*.json")
    if how == "cut short":
        file.write_text('{"id"', encoding="utf-8")
        return (lambda: None), f"{file} cannot be read. Restore it from a backup"
    shut = {"file": file, "folder": folder, "home": home}[how]
    mode = shut.stat().st_mode
    shut.chmod(0)
    said = {"file": f"{file} cannot be opened", "folder": f"{folder} cannot be opened"}
    return (lambda: shut.chmod(mode)), said.get(how, f"cannot use the keystore {folder}") + ": Perm"


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs a normal user")
@pytest.mark.parametrize("how", ["cut short", "file", "folder", "home"])
def test_an_identity_that_cannot_be_read_is_never_missing(capsys, monkeypatch, tmp_path, how):
    """Each command says which file it is, and makes none in its place."""
    from vouch import autosign
    from vouch.keys import KeyManager
    from vouch.servers.common import SetupError, resolve_identity

    try:
        from vouch.servers import mcp_signer
    except ImportError:  # the MCP SDK needs Python 3.10
        mcp_signer = None

    for name in ("VOUCH_KEY", "VOUCH_DID", "VOUCH_KEY_PASSPHRASE", "VOUCH_POLICY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    home = tmp_path / "vouch"
    monkeypatch.setenv("VOUCH_DIR", str(home))
    monkeypatch.setattr("vouch.keys.KEYS_DIR", str(home / "keys"))
    real, folder = KeyManager.__init__, str(home / "keys")
    monkeypatch.setattr(KeyManager, "__init__", lambda self, key_dir=folder: real(self, folder))
    mine = generate_identity("mine.example.com")
    KeyManager().save_identity(mine)
    other = tmp_path / "other.json"
    save(str(other), from_key_pair(generate_identity()))
    Path("a.png").write_bytes(b"no picture")
    undo, said = _shut(home, how)
    commands = [
        ("whoami",),
        ("init", "--yes"),
        ("init", "--env"),
        ("init", "--env", "--did", mine.did),
        ("init", "--add-post-quantum-key"),
        ("media", "sign", "a.png", "-o", "b.png"),
        ("keys", "convert", "--from-keystore", mine.did, "--out", "new.json"),
        (*SIGN,),
        (*SIGN, "--did", mine.did),
    ]
    try:
        for argv in commands:
            code, out, err = run(capsys, *argv)
            assert code == 1 and said in err, (argv, out, err)
            assert "GENERATED" not in out and "signed" not in out
        with pytest.raises(SetupError) as problem:
            resolve_identity(did=None, key_path=None)
        assert said in str(problem.value)
        for did in (None, mine.did):
            if did:
                monkeypatch.setenv("VOUCH_DID", did)
            autosign.reset_default_signer()
            assert autosign.resolve_signer() is None
            if mcp_signer is not None:
                assert said in mcp_signer._no_identity_message()
        # Nor is another identity's key taken for this one's.
        monkeypatch.setenv("VOUCH_KEY", str(other))
        code, out, err = run(capsys, *SIGN)
        assert code == 1 and said in err and "Codex" not in out
    finally:
        undo()
        autosign.reset_default_signer()
    assert [p.name for p in (home / "keys").glob("*.json")] == ["did-web-mine.example.com.json"]


def _multikey_of(identity):
    seed = json.loads(identity.private_key_jwk)["d"]
    return encode_secret("Ed25519", base64.urlsafe_b64decode(seed + "=="))


def test_a_bare_key_that_is_also_saved(capsys, two, monkeypatch, tmp_path):
    x, _ = two
    text = _multikey_of(x)
    bare = tmp_path / "bare.key"
    bare.write_text(text)
    bare.chmod(0o600)
    for given in (str(bare), text):
        monkeypatch.setenv("VOUCH_KEY", given)
        code, out, err = run(capsys, *SIGN, "--did", x.did)
        assert code == 0 and text not in out, err
        assert "Or the sidecar: " in out
        for extra in ({}, {"VOUCH_KEY": given}):
            assert _signs_as(client_lines(out)["Codex"], extra)[0] == x.did
    # The key of an identity that is not saved, given as it is: the sidecar takes it.
    monkeypatch.setenv("VOUCH_KEY", _multikey_of(generate_identity()))
    assert "Or the sidecar: " in run(capsys, *SIGN)[1]


def test_signer_of_a_domain_with_a_new_key_in_a_bare_file(capsys, two, monkeypatch, tmp_path):
    x, _ = two
    new = generate_identity("x.example.com")
    (tmp_path / "new.jwk").write_text(new.private_key_jwk)
    (tmp_path / "new.jwk").chmod(0o600)
    monkeypatch.setenv("VOUCH_KEY", str(tmp_path / "new.jwk"))
    code, out, err = run(capsys, *SIGN, "--did", x.did)
    assert code == 0 and "vouch sidecar" not in out, err
    for command in client_lines(out).values():
        key = Signer.from_keypair(new).get_public_key_multikey()
        assert _signs_as(command, {}) == [x.did, key]


def test_signer_with_a_key_file_beside_a_linked_identity(capsys, two, monkeypatch, tmp_path):
    """VOUCH_KEY is the key; what the saved file's name leads to is not used."""
    did = "did:web:z.example.com"
    (tmp_path / "vouch" / "keys" / "did-web-z.example.com.json").symlink_to(tmp_path / "y.json")
    monkeypatch.setenv("VOUCH_DID", did)
    code, out, err = run(capsys, *SIGN, "--did", did)
    assert code == 0 and did in out, err


def test_a_signers_policy_for_another_computer(capsys, two, monkeypatch, tmp_path):
    """--did with no key for it here: the policy is written, and no line that
    would sign with some other key."""
    from vouch.keys import KeyManager

    (tmp_path / "vouch" / "keys" / "torn.json").write_text("{")
    for key in (os.environ["VOUCH_KEY"], "ephemeral", ""):
        monkeypatch.setenv("VOUCH_KEY", key)
        code, out, err = run(capsys, *SIGN, "--did", "did:web:srv.example")
        assert code == 0, err
        assert "This computer has no key for it" in out and not client_lines(out)
        assert "vouch mcp-signer --policy vouch-policy.json" in out

    def refused(self, key_dir=None):
        raise PermissionError("cannot use the keystore")

    # A home that cannot be written, where nothing was ever saved.
    monkeypatch.setattr(KeyManager, "__init__", refused)
    monkeypatch.setattr("vouch.keys.KEYS_DIR", str(tmp_path / "home" / ".vouch" / "keys"))
    assert run(capsys, *SIGN, "--did", "did:web:srv.example")[0] == 0


def test_the_personal_policy_when_another_one_is_in_use(capsys, me, monkeypatch, tmp_path):
    from vouch.policy._file import cli_policy_path

    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / "mine"))
    personal = cli_policy_path(os.environ)
    assert "--policy" not in run(capsys, *SIGN, personal)[1]
    monkeypatch.setenv("VOUCH_POLICY", "other.json")
    assert f"mcp-signer --policy {personal}" in run(capsys, *SIGN, personal)[1]


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="needs a normal user")
def test_an_identity_that_cannot_be_opened_is_not_called_missing(capsys, me, monkeypatch):
    from vouch.keys import KeyManager

    (file,) = Path(KeyManager().key_dir).glob("*.json")
    file.chmod(0)
    for named in (None, me):
        if named:
            monkeypatch.setenv("VOUCH_DID", named)
        code, _, err = run(capsys, "whoami")
        assert code == 1 and f"{file} cannot be opened: Permission denied" in err
    file.chmod(0o600)
    whole = file.read_text(encoding="utf-8")
    # As Windows PowerShell writes a copy, and cut short.
    for held in (whole.encode("utf-16"), b"\xef\xbb\xbf" + whole.encode(), b"{"):
        file.write_bytes(held)
        code, _, err = run(capsys, "whoami")
        assert code == 1 and f"{file} cannot be read. Restore it from a backup" in err
    file.parent.chmod(0)
    try:
        for argv in (("whoami",), (*SIGN, "--did", me)):
            code, _, err = run(capsys, *argv)
            assert code == 1 and f"{file.parent} cannot be opened: Permission denied" in err
    finally:
        file.parent.chmod(0o700)


def test_a_damaged_identity_is_not_called_missing(capsys, me):
    from vouch.keys import KeyManager, generate_identity

    folder = Path(KeyManager().key_dir)
    (file,) = folder.glob("*.json")
    file.write_text(file.read_text()[:40])
    for words in (("whoami",), ("policy", "init", "--signer", "--action", "read")):
        code, _, err = run(capsys, *words)
        assert code == 1 and f"{file} cannot be read. Restore it from a backup" in err
        assert "vouch init" not in err
    # The signer would refuse every call, with another one beside it too.
    KeyManager().save_identity(generate_identity())
    code, _, err = run(capsys, "policy", "init", "--signer", "--action", "read")
    assert (
        code == 1 and "Restore it from a backup" in err and not Path("vouch-policy.json").exists()
    )


def test_the_line_for_the_key_file_can_be_pasted(tmp_path):
    folder = tmp_path / "home" / "my keys"
    env = {**os.environ, "HOME": str(tmp_path / "home"), "VOUCH_DIR": str(folder)}
    for name in ("VOUCH_KEY", "VOUCH_DID", "VOUCH_KEY_PASSPHRASE"):
        env.pop(name, None)
    words = [sys.executable, "-m", "vouch.cli", "init", "--yes", "--no-passphrase"]
    said = subprocess.run(words, env=env, capture_output=True, text=True, check=True).stdout
    line = next(line for line in said.splitlines() if "export VOUCH_KEY=" in line)
    line = line[line.index("export") :]
    shown = subprocess.run(
        ["sh", "-c", f'{line}; printf %s "$VOUCH_KEY"'], env=env, capture_output=True, text=True
    )
    assert shown.stderr == "" and Path(shown.stdout).parent == folder / "keyfiles"


def test_signer_says_what_to_install_first(capsys, me, monkeypatch):
    import importlib.util

    argv = ["policy", "init", "--signer", "--action", "read"]
    for found in (None, object()):
        monkeypatch.setattr(importlib.util, "find_spec", lambda *_, found=found: found)
        _, out, _ = run(capsys, *argv)
        assert ('First: pip install "vouch-protocol[mcp-signer]"' in out) == (found is None)


@pytest.mark.parametrize(
    "text",
    [
        "version: 1  # ours\nrules:\n  - did: DID   # this one\n    allow:\n"
        "      - action: a\n        resource: x\n        target: t\n\n# the end\n",
        "version: 1\nrules:\n- allow:\n  - {action: a, resource: x, target: t}\n  did: did:web:b.com\n",
        "version: 1 # no rules\ntarget: files\n",
        '{\n  "rules": [\n    {"did": "DID",   "allow": []},\n    {"did": "did:web:b.com", "allow": []}\n'
        '  ],\n  "version": 1\n}\n',
        '{"version":1}',
    ],
)
def test_signer_keeps_the_look_of_the_file(capsys, me, text):
    name = "p.json" if text.startswith("{") else "p.yaml"
    if name == "p.yaml":
        pytest.importorskip("yaml")
    with open(name, "w") as handle:
        handle.write(text.replace("DID", me))
    os.chmod(name, 0o600)
    code, out, err = run(capsys, "policy", "init", name, "--signer", "--action", "pay")
    assert code == 0, err
    after = open(name).read()
    kept = [line for line in text.replace("DID", me).splitlines() if "rules" not in line]
    if name == "p.yaml":
        assert all(line in after.splitlines() for line in kept)
    assert load_policy(name).rules.check(me, "pay", "t", "x").allow


def test_signer_takes_a_did_and_says_which_key_it_is_about(capsys, me, monkeypatch):
    other = identity()[0]
    assert run(capsys, "policy", "init", "--signer", "--did", other, "--action", "read")[0] == 0
    assert read()["rules"][0]["did"] == other
    code, _, err = run(capsys, "policy", "init", "q.json", "--did", other, "--action", "read")
    assert code == 1 and "--did goes with --signer" in err
    # A key that is not the saved one never gets the saved one's rule.
    monkeypatch.setenv("VOUCH_KEY", "ephemeral")
    code, _, err = run(capsys, "policy", "init", "q.json", "--signer", "--action", "read")
    assert code == 1 and "a new identity that is never saved" in err
    monkeypatch.setenv("VOUCH_KEY", "kms:aws:arn:x")
    code, _, err = run(capsys, "policy", "init", "q.json", "--signer", "--action", "read")
    assert code == 1 and "set VOUCH_DID to its DID" in err
    monkeypatch.setenv("VOUCH_DID", other)
    assert run(capsys, "policy", "init", "q.json", "--signer", "--action", "read")[0] == 0
    assert read("q.json")["rules"][0]["did"] == other
    code, _, err = run(capsys, "policy", "init", "r.json", "--signer", "--action", " , ")
    assert code == 1 and "Name what it may sign" in err


def test_the_letter_case_of_a_did_web_host_does_not_count(capsys):
    for typed in ("did:web:Acme.com", "Acme.com", "did:web:acme.com"):
        assert run(capsys, "policy", "init", "--force", "--root", typed)[0] == 0
        assert read()["trust"]["roots"] == ["did:web:acme.com"]
    run(capsys, "policy", "init", "--force", "--root", "did:web:Acme.com%3A8443:Users:Bob")
    assert read()["trust"]["roots"] == ["did:web:acme.com%3A8443:Users:Bob"]


def test_root_prints_a_grant_that_fits_what_the_server_advises(capsys):
    """Both say: the tool's name is the resource."""
    out = run(capsys, "policy", "init", "--root", "a.com")[1]
    assert "vouch delegate --to AGENT_DID --action TOOL --resource TOOL --out grant.json" in out
    argv = ["--root", "a.com", "--action", "read", "--resource", "reports", "--target", "api"]
    out = run(capsys, "policy", "init", "q.json", *argv)[1]
    assert "--action read --target api --resource reports --out grant.json" in out


@pytest.mark.parametrize(
    "typed, hint",
    [
        ("https://x.com/a/*", "--resource https://x.com/a"),
        ("a/*/b", "--resource a"),
        ("reports/q*", "--resource reports"),
        ("**", "Name the actions"),
    ],
)
def test_delegate_says_what_to_type_for_a_pattern(capsys, me, typed, hint):
    argv = ["delegate", "--to", identity()[0], "--action", "read", "--resource", typed]
    code, out, err = run(capsys, *argv)
    assert code == 1 and not out and err.strip().splitlines()[0].endswith(hint) or hint in err


def test_signer_names_the_sidecar_for_a_file_it_can_read(capsys, me):
    argv = ["policy", "init", "--signer", "--action", "read"]
    assert "vouch sidecar --policy p.json" in run(capsys, *argv, "p.json")[1]
    out = run(capsys, *argv, "p.yaml")[1]
    assert "vouch mcp-signer --policy " in out and "vouch sidecar" not in out


def test_signer_asks_a_person_what_it_may_sign(capsys, me):
    # A usage mistake: exit 2, with the command's usage line under the error.
    code, _, err = run(capsys, "policy", "init", "--signer")
    assert code == 2 and "vouch policy init --signer --action ACTION" in err
    assert "usage: vouch policy init" in err
    code, _, err = run(capsys, "policy", "init", "--signer", "--action", "read", "--root", "a.com")
    assert code == 2 and "Write a file for each" in err
    assert "usage: vouch policy init" in err
    assert not os.path.exists("vouch-policy.json")


def test_signer_without_an_identity_says_how_to_make_one(capsys, no_identity):
    code, _, err = run(capsys, "policy", "init", "--signer", "--action", "read")
    assert code == 1 and "vouch init" in err and not os.path.exists("vouch-policy.json")


def test_each_thing_a_signer_may_sign_keeps_its_own_target(capsys, me):
    """A second permission must not land on the first one's service."""
    argv = ["policy", "init", "--signer"]
    out = run(capsys, *argv, "--action", "a", "--target", "alpha", "--resource", "r")[1]
    assert "On: target alpha, resource r and anything under it" in out
    out = run(capsys, *argv, "--action", "b", "--target", "beta", "--resource", "r/*")[1]
    assert "On: target beta, resource r/*\n" in out
    out = run(capsys, *argv, "--action", "c")[1]
    assert "On: any target, any resource" in out
    assert "says so already" in run(capsys, *argv, "--action", "c")[1]
    policy = read()
    assert "target" not in policy
    assert policy["rules"][0]["allow"] == [
        {"action": "a", "target": "alpha", "resource": "r/**"},
        {"action": "b", "target": "beta", "resource": "r/*"},
        {"action": "c", "target": "*", "resource": "**"},
    ]


def test_a_signer_file_with_a_target_of_its_own_gets_no_second_copy(capsys, me):
    allow = [{"action": "a", "resource": "**"}]
    document = {"version": 1, "target": "alpha", "rules": [{"did": me, "allow": allow}]}
    with open("vouch-policy.json", "w", encoding="utf-8") as handle:
        json.dump(document, handle)
    argv = ["policy", "init", "--signer", "--action", "a", "--target"]
    assert "says so already" in run(capsys, *argv, "alpha")[1]
    assert "Added to" in run(capsys, *argv, "beta")[1]
    assert read()["rules"][0]["allow"][1]["target"] == "beta"


def test_signer_for_a_did_says_how_to_start_as_it(capsys, me, monkeypatch):
    from vouch.keys import KeyManager, generate_identity

    argv = ["policy", "init", "--signer", "--action", "read", "--did"]
    out = run(capsys, *argv, me)[1]
    assert "VOUCH_DID" not in out
    monkeypatch.setenv("VOUCH_DID", me)
    KeyManager().save_identity(generate_identity("other.example"))
    out = run(capsys, *argv, "did:web:other.example", "o.json")[1]
    assert "VOUCH_DID=did:web:other.example vouch mcp-signer --policy" in out
    assert "VOUCH_DID=did:web:other.example vouch sidecar --policy o.json" in out


def test_a_grant_says_when_it_ends_and_may_cap_what_is_spent(capsys, me):
    to = identity()[0]
    argv = ["delegate", "--to", to, "--action", "pay", "--resource", "invoices"]
    code, out, err = run(capsys, *argv, "--max-spend", "100")
    grant = json.loads(out)
    assert code == 0 and grant["credentialSubject"]["intent"]["policy"] == {"maxSpend": 100}
    ends = grant["validUntil"][:16].replace("T", " ")
    assert f"It ends {ends} UTC. For longer, add for example --valid-for 30d" in err
    code, out, err = run(capsys, *argv, "--valid-for", "30d", "--out", "grant.json")
    assert code == 0 and "grant.json" in out and "For longer" not in err
    with open("grant.json", encoding="utf-8") as handle:
        grant = json.load(handle)
    assert "policy" not in grant["credentialSubject"]["intent"]
    starts, ends = (
        datetime.fromisoformat(grant[k].replace("Z", "+00:00")) for k in ("validFrom", "validUntil")
    )
    assert (ends - starts).days == 30
    for bad in ("-1", "nan", "inf", "much", ""):
        with pytest.raises(SystemExit):
            run(capsys, *argv, f"--max-spend={bad}")
    argv[2] = "helper"
    code, out, err = run(capsys, *argv)
    assert code == 1 and not out and "--to takes the agent's DID" in err


def test_root_with_a_pattern_prints_a_grant_that_works(capsys):
    argv = ["policy", "init", "--root", "a.com", "--action", "read", "--resource"]
    assert "--resource reports --out" in run(capsys, *argv, "reports/**")[1]
    assert "--resource a/b --out" in run(capsys, *argv, "a/b/*/c", "--force")[1]
    assert "--resource TOOL --out" in run(capsys, *argv, "**", "--force")[1]


# -- what goes wrong ----------------------------------------------------------


@posix
@pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() == 0, reason="root may write anywhere")
@pytest.mark.parametrize("mode", [0o500, 0o000])
def test_a_folder_that_may_not_be_changed_is_named(capsys, here, mode):
    (here / "shut").mkdir()
    write("shut/p.json", roots=[ROOT])
    os.chmod("shut", mode)
    try:
        code, _, err = run(capsys, "trust", "b.com", "--policy", "shut/p.json")
    finally:
        os.chmod("shut", 0o700)
    assert code == 1 and "cannot change shut/p.json: Permission denied" in err
    assert read("shut/p.json")["trust"]["roots"] == [ROOT]


@posix
def test_a_folder_another_program_keeps_locked_is_not_waited_for_without_end(
    capsys, here, monkeypatch
):
    import fcntl

    from vouch.policy import _edit

    monkeypatch.setattr(_edit, "LOCK_SECONDS", 0.2)
    write(roots=[ROOT])
    held = os.open(str(here), os.O_RDONLY)
    try:
        fcntl.flock(held, fcntl.LOCK_EX)
        code, _, err = run(capsys, "trust", "b.com")
        assert code == 1 and "another program keeps the folder" in err
    finally:
        os.close(held)
    assert run(capsys, "trust", "b.com")[0] == 0


def test_a_guard_whose_policy_trusts_nobody_names_the_command():
    write()
    with pytest.raises(PolicyError, match="run vouch trust yourcompany.com"):
        Guard(load_policy())


def test_yaml_with_an_anchor_says_why(capsys):
    pytest.importorskip("yaml")
    with open("p.yaml", "w", encoding="utf-8") as handle:
        handle.write("version: 1\ntrust:\n  roots: &r [a.com]\n")
    code, _, err = run(capsys, "policy", "check", "p.yaml")
    assert code == 1 and "anchors, aliases and merge keys are not allowed" in err


@pytest.mark.parametrize("old", ["vouch-policy.json", "vouch-policy.yaml"])
def test_a_policy_written_anew_keeps_its_list_of_who_is_stopped(tmp_path, capsys, monkeypatch, old):
    monkeypatch.chdir(tmp_path)
    if old.endswith("yaml"):
        pytest.importorskip("yaml")
    line = "/srv/vouch/vouch-revoked.json"
    texts = {
        "json": '{"version": 1, "checks": {"revokedList": "%s"}}',
        "yaml": "version: 1\nchecks:\n  revokedList: %s\n",
    }
    again = ("policy", "init", "--root", ROOT, "--force")
    policy = tmp_path / old
    policy.write_text(texts[old.rpartition(".")[2]] % line)
    policy.chmod(0o600)
    code, out, _ = run(capsys, *again)
    assert code == 0 and "Kept from before: checks.revokedList" in out and line in out
    assert load_policy("vouch-policy.json").checks.revoked_list == line
    # One that cannot be read, and may name such a list, is not written over.
    policy = tmp_path / "vouch-policy.json"
    policy.write_text('{"checks": {"revokedList": ')
    code, out, err = run(capsys, *again)
    assert code == 1 and "lets them in again" in err and "delete it" in err
    policy.write_text("{")
    assert run(capsys, *again)[0] == 0
    assert load_policy("vouch-policy.json").checks.revoked_list is None


@pytest.mark.parametrize(
    "roots, named",
    [
        (["yourcompany.com"], ROOT),
        ([ISSUER], ISSUER),
        (["yourcompany.com", ISSUER], "one of the identities above"),
    ],
)
def test_the_grant_step_names_who_signs_for_a_domain_or_a_did(capsys, roots, named):
    company_did, _ = identity()
    roots = [company_did if r == ISSUER else r for r in roots]
    named = company_did if named == ISSUER else named
    argv = [a for r in roots for a in ("--root", r)]
    code, out, _ = run(capsys, "policy", "init", *argv)
    assert code == 0
    assert f"Then give each agent a grant, signed as {named}:" in out
    # A did:key is not a company, so no line calls it one.
    assert "company named above" not in out
